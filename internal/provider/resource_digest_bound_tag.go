package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/gitbolt"
)

var (
	_ resource.Resource              = &digestBoundTagResource{}
	_ resource.ResourceWithConfigure = &digestBoundTagResource{}
)

type digestBoundTagResource struct {
	cfg *ProviderConfig
}

type digestBoundTagModel struct {
	ID              types.String `tfsdk:"id"`
	Repository      types.String `tfsdk:"repository"`
	BaseName        types.String `tfsdk:"base_name"`
	TargetRef       types.String `tfsdk:"target_ref"`
	ExpectBlake3    types.String `tfsdk:"expect_blake3"`
	RequireCarrying types.Bool   `tfsdk:"require_carrying"`
	AllowShallow    types.Bool   `tfsdk:"allow_shallow"`
	PushRemote      types.String `tfsdk:"push_remote"`
	RetainOnDestroy types.Bool   `tfsdk:"retain_on_destroy"`
	TagName         types.String `tfsdk:"tag_name"`
	FullRef         types.String `tfsdk:"full_ref"`
	CommitSHA1      types.String `tfsdk:"commit_sha1"`
	Blake3          types.String `tfsdk:"blake3"`
	Status          types.String `tfsdk:"status"`
}

func NewDigestBoundTagResource() resource.Resource {
	return &digestBoundTagResource{}
}

func (r *digestBoundTagResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_digest_bound_tag"
}

func (r *digestBoundTagResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Declaratively creates, verifies, and drift-checks a digest-bound Git tag (<base_name>+blake3-<64-hex>) pointing to a verified commit in a local repository (and optionally pushes it to a remote).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "Full ref name of the digest-bound tag (refs/tags/<base_name>+blake3-<64-hex>).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"repository": schema.StringAttribute{
				Required:      true,
				Description:   "Local path to the Git repository.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"base_name": schema.StringAttribute{
				Required:      true,
				Description:   "Human-readable tag prefix (e.g. \"v1.2.3\" or \"deploy/prod-2026-11-29\") without the +blake3-<64-hex> suffix.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"target_ref": schema.StringAttribute{
				Required:      true,
				Description:   "Target Git ref or commit OID to verify and bind.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"expect_blake3": schema.StringAttribute{
				Optional:      true,
				Description:   "Optional 64-hex expected b3_commit digest; creation fails if target_ref does not match.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"require_carrying": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(true),
				Description: "Require the target commit to carry verified bolt-* headers (default: true). Set false to bind a plain commit's canonical b3_commit during incremental adoption.",
			},
			"allow_shallow": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "Allow verification to stop at .git/shallow grafts (default: false).",
			},
			"push_remote": schema.StringAttribute{
				Optional:    true,
				Description: "Optional Git remote name or URL to push the digest-bound tag to upon creation.",
			},
			"retain_on_destroy": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "If true, Terraform/OpenTofu leaves the immutable tag intact in Git on destroy (default: false).",
			},
			"tag_name": schema.StringAttribute{
				Computed:      true,
				Description:   "Created digest-bound tag name (<base_name>+blake3-<64-hex>).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"full_ref": schema.StringAttribute{
				Computed:      true,
				Description:   "Full Git ref (refs/tags/<tag_name>).",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"commit_sha1": schema.StringAttribute{
				Computed:      true,
				Description:   "40-hex SHA-1 OID of the verified bound commit.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"blake3": schema.StringAttribute{
				Computed:      true,
				Description:   "64-hex canonical b3_commit BLAKE3 digest bound into tag_name.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"status": schema.StringAttribute{
				Computed:    true,
				Description: "Verification status of the bound commit.",
			},
		},
	}
}

func (r *digestBoundTagResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cfg, ok := req.ProviderData.(*ProviderConfig)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type", fmt.Sprintf("expected *ProviderConfig, got %T", req.ProviderData))
		return
	}
	r.cfg = cfg
}

func (r *digestBoundTagResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan digestBoundTagModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	baseName := strings.TrimPrefix(plan.BaseName.ValueString(), "refs/tags/")
	if baseName == "" || strings.HasPrefix(baseName, "-") {
		resp.Diagnostics.AddError("Invalid base_name", fmt.Sprintf("invalid tag base_name %q", plan.BaseName.ValueString()))
		return
	}

	var wantDigest *gitbolt.Digest
	refPin, err := gitbolt.ExtractBlake3PinFromRefname(plan.TargetRef.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid target_ref pin", err.Error())
		return
	}
	var explicit *gitbolt.Digest
	if !plan.ExpectBlake3.IsNull() && !plan.ExpectBlake3.IsUnknown() && plan.ExpectBlake3.ValueString() != "" {
		d, err := gitbolt.ParseDigest(plan.ExpectBlake3.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Invalid expect_blake3", err.Error())
			return
		}
		explicit = &d
	}
	wantDigest, err = gitbolt.AgreeDigest(refPin, explicit)
	if err != nil {
		resp.Diagnostics.AddError("Conflicting BLAKE3 expectations", err.Error())
		return
	}

	repo, err := gitbolt.OpenLocal(ctx, r.cfg.GitBinary, plan.Repository.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to open repository", err.Error())
		return
	}
	defer repo.Close()

	rawOID, err := repo.RevParse(ctx, plan.TargetRef.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to resolve target_ref", err.Error())
		return
	}
	commitOID, isCommit, err := gitbolt.PeelToCommit(repo, rawOID)
	if err != nil || !isCommit {
		resp.Diagnostics.AddError("target_ref does not resolve to a commit", fmt.Sprintf("ref %q err=%v", plan.TargetRef.ValueString(), err))
		return
	}

	ck := gitbolt.NewContextKeys()
	rep, err := gitbolt.InspectCommitChain(repo, ck, commitOID, wantDigest, plan.AllowShallow.ValueBool(), true)
	if err != nil {
		resp.Diagnostics.AddError("Store error during verification", err.Error())
		return
	}

	policy := "ignore"
	if plan.RequireCarrying.ValueBool() {
		policy = "error"
	}
	if !enforceCommitPolicy(plan.TargetRef.ValueString(), rep, wantDigest, policy, &resp.Diagnostics) {
		return
	}
	if rep.Digest == nil {
		resp.Diagnostics.AddError("Cannot compute canonical b3_commit digest", "commit tip digest unavailable (shallow plain boundary)")
		return
	}

	tagName, err := gitbolt.BindDigestRef(baseName, rep.Digest.Hex())
	if err != nil {
		resp.Diagnostics.AddError("Failed to construct digest-bound tag name", err.Error())
		return
	}
	fullRef := "refs/tags/" + tagName
	if err := repo.UpdateRef(ctx, fullRef, commitOID); err != nil {
		resp.Diagnostics.AddError("Failed to create digest-bound tag", err.Error())
		return
	}
	if !plan.PushRemote.IsNull() && !plan.PushRemote.IsUnknown() && plan.PushRemote.ValueString() != "" {
		if err := repo.PushRef(ctx, plan.PushRemote.ValueString(), fullRef); err != nil {
			resp.Diagnostics.AddError("Failed to push digest-bound tag to remote", err.Error())
			return
		}
	}

	plan.ID = types.StringValue(fullRef)
	plan.TagName = types.StringValue(tagName)
	plan.FullRef = types.StringValue(fullRef)
	plan.CommitSHA1 = types.StringValue(commitOID.Hex())
	plan.Blake3 = types.StringValue(rep.Digest.Hex())
	plan.Status = types.StringValue(string(rep.Status))

	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *digestBoundTagResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state digestBoundTagModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	repo, err := gitbolt.OpenLocal(ctx, r.cfg.GitBinary, state.Repository.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to open repository on refresh", err.Error())
		return
	}
	defer repo.Close()

	fullRef := state.FullRef.ValueString()
	rawOID, err := repo.RevParse(ctx, fullRef)
	if err != nil {
		// Tag was deleted out-of-band; remove from state so Terraform/OpenTofu recreates it.
		resp.State.RemoveResource(ctx)
		return
	}
	commitOID, isCommit, err := gitbolt.PeelToCommit(repo, rawOID)
	if err != nil || !isCommit {
		resp.Diagnostics.AddError("Digest-bound tag tampered", fmt.Sprintf("%s no longer points to a valid commit: %v", fullRef, err))
		return
	}

	pin, err := gitbolt.ExtractBlake3PinFromRefname(fullRef)
	if err != nil || pin == nil {
		resp.Diagnostics.AddError("Corrupt state full_ref", fmt.Sprintf("state ref %q lacks valid BLAKE3 pin: %v", fullRef, err))
		return
	}

	ck := gitbolt.NewContextKeys()
	rep, err := gitbolt.InspectCommitChain(repo, ck, commitOID, pin, state.AllowShallow.ValueBool(), true)
	if err != nil {
		resp.Diagnostics.AddError("Store error re-verifying digest-bound tag", err.Error())
		return
	}
	policy := "ignore"
	if state.RequireCarrying.ValueBool() {
		policy = "error"
	}
	if !enforceCommitPolicy(fullRef, rep, pin, policy, &resp.Diagnostics) {
		return
	}

	state.CommitSHA1 = types.StringValue(commitOID.Hex())
	state.Status = types.StringValue(string(rep.Status))
	if rep.Digest != nil {
		state.Blake3 = types.StringValue(rep.Digest.Hex())
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *digestBoundTagResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state digestBoundTagModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Preserve existing computed state fields and update only mutable non-replacing attributes.
	state.RequireCarrying = plan.RequireCarrying
	state.AllowShallow = plan.AllowShallow
	state.PushRemote = plan.PushRemote
	state.RetainOnDestroy = plan.RetainOnDestroy

	repo, err := gitbolt.OpenLocal(ctx, r.cfg.GitBinary, state.Repository.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to open repository", err.Error())
		return
	}
	defer repo.Close()

	fullRef := state.FullRef.ValueString()
	rawOID, err := repo.RevParse(ctx, fullRef)
	if err != nil {
		resp.Diagnostics.AddError("Digest-bound tag missing during update", err.Error())
		return
	}
	commitOID, isCommit, err := gitbolt.PeelToCommit(repo, rawOID)
	if err != nil || !isCommit {
		resp.Diagnostics.AddError("Digest-bound tag invalid during update", fmt.Sprintf("%s: %v", fullRef, err))
		return
	}
	pin, err := gitbolt.ExtractBlake3PinFromRefname(fullRef)
	if err != nil || pin == nil {
		resp.Diagnostics.AddError("Invalid state full_ref", fmt.Sprintf("%q: %v", fullRef, err))
		return
	}
	rep, err := gitbolt.InspectCommitChain(repo, gitbolt.NewContextKeys(), commitOID, pin, state.AllowShallow.ValueBool(), true)
	if err != nil {
		resp.Diagnostics.AddError("Store error re-verifying tag on update", err.Error())
		return
	}
	policy := "ignore"
	if state.RequireCarrying.ValueBool() {
		policy = "error"
	}
	if !enforceCommitPolicy(fullRef, rep, pin, policy, &resp.Diagnostics) {
		return
	}
	state.CommitSHA1 = types.StringValue(commitOID.Hex())
	state.Status = types.StringValue(string(rep.Status))
	if rep.Digest != nil {
		state.Blake3 = types.StringValue(rep.Digest.Hex())
	}

	if !state.PushRemote.IsNull() && !state.PushRemote.IsUnknown() && state.PushRemote.ValueString() != "" {
		if err := repo.PushRef(ctx, state.PushRemote.ValueString(), fullRef); err != nil {
			resp.Diagnostics.AddError("Failed to push digest-bound tag", err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *digestBoundTagResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state digestBoundTagModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state.RetainOnDestroy.ValueBool() {
		return
	}

	repo, err := gitbolt.OpenLocal(ctx, r.cfg.GitBinary, state.Repository.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to open repository on destroy", err.Error())
		return
	}
	defer repo.Close()

	fullRef := state.FullRef.ValueString()
	if _, err := repo.RevParse(ctx, fullRef); err == nil {
		if err := repo.DeleteRef(ctx, fullRef); err != nil {
			resp.Diagnostics.AddError("Failed to delete local digest-bound tag", err.Error())
			return
		}
	}
	if !state.PushRemote.IsNull() && !state.PushRemote.IsUnknown() && state.PushRemote.ValueString() != "" {
		if err := repo.DeleteRemoteRef(ctx, state.PushRemote.ValueString(), fullRef); err != nil {
			resp.Diagnostics.AddError("Failed to delete remote digest-bound tag", err.Error())
			return
		}
	}
}
