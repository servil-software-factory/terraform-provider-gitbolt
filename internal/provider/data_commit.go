package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/gitbolt"
)

var (
	_ datasource.DataSource              = &commitDataSource{}
	_ datasource.DataSourceWithConfigure = &commitDataSource{}
)

type commitDataSource struct {
	cfg *ProviderConfig
}

type commitDataSourceModel struct {
	ID                         types.String `tfsdk:"id"`
	Repository                 types.String `tfsdk:"repository"`
	Ref                        types.String `tfsdk:"ref"`
	ExpectBlake3               types.String `tfsdk:"expect_blake3"`
	MissingPolicy              types.String `tfsdk:"missing_policy"`
	AllowShallow               types.Bool   `tfsdk:"allow_shallow"`
	VerifySubmodules           types.Bool   `tfsdk:"verify_submodules"`
	Profile                    types.String `tfsdk:"profile"`
	CommitSHA1                 types.String `tfsdk:"commit_sha1"`
	Blake3                     types.String `tfsdk:"blake3"`
	DigestBoundRef             types.String `tfsdk:"digest_bound_ref"`
	Status                     types.String `tfsdk:"status"`
	Verified                   types.Bool   `tfsdk:"verified"`
	AncestryKind               types.String `tfsdk:"ancestry_kind"`
	ShallowGrafts              types.List   `tfsdk:"shallow_grafts"`
	CarryingCommits            types.Int64  `tfsdk:"carrying_commits"`
	PlainCommits               types.Int64  `tfsdk:"plain_commits"`
	LegacySHA1Gitlinks         types.Int64  `tfsdk:"legacy_sha1_gitlinks"`
	AssertedBlake3Gitlinks     types.Int64  `tfsdk:"asserted_blake3_gitlinks"`
	VerifiedSubmodules         types.Int64  `tfsdk:"verified_submodules"`
	UnknownCompanionAlgorithms types.List   `tfsdk:"unknown_companion_algorithms"`
}

func NewCommitDataSource() datasource.DataSource {
	return &commitDataSource{}
}

func (d *commitDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_commit"
}

func (d *commitDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Verifies a Git commit (local repository or remote URL) under the git-bolt-blake3-v1 specification, enforcing digest-bound refs (<ref>+blake3-<64-hex>) and optional expect_blake3 pins.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Canonical identifier (<profile>:<blake3> or <profile>:<sha1>).",
			},
			"repository": schema.StringAttribute{
				Required:    true,
				Description: "Local path to a Git repository or a remote Git URL (fetched into a private ephemeral bare repository).",
			},
			"ref": schema.StringAttribute{
				Required:    true,
				Description: "Git ref, tag, branch, or commit OID. If ref carries a +blake3-<64-hex> digest-bound suffix, the target commit MUST match that digest.",
			},
			"expect_blake3": schema.StringAttribute{
				Optional:    true,
				Description: "Optional 64-character lowercase hex expected b3_commit digest. Must agree with any +blake3-<64-hex> pin in ref.",
			},
			"missing_policy": schema.StringAttribute{
				Optional:    true,
				Description: "Policy when the target commit lacks bolt-* headers: \"error\" (fail-closed), \"warn\", or \"ignore\" (transparent adoption). Defaults to provider default_missing_policy (\"error\").",
			},
			"allow_shallow": schema.BoolAttribute{
				Optional:    true,
				Description: "Allow verification to stop at .git/shallow grafts (defaults to provider default_allow_shallow, false).",
			},
			"verify_submodules": schema.BoolAttribute{
				Optional:    true,
				Description: "Independently verify locally checked-out submodule repositories against bolt-gitlink digests (default: false).",
			},
			"profile": schema.StringAttribute{
				Computed:    true,
				Description: "Canonicalization profile ID (\"git-bolt-blake3-v1\").",
			},
			"commit_sha1": schema.StringAttribute{
				Computed:    true,
				Description: "Peeled 40-hex Git SHA-1 commit OID.",
			},
			"blake3": schema.StringAttribute{
				Computed:    true,
				Description: "Computed 64-hex canonical b3_commit BLAKE3 digest (empty only when a plain shallow boundary prevents full tip digest computation).",
			},
			"digest_bound_ref": schema.StringAttribute{
				Computed:    true,
				Description: "Digest-bound identifier (<base-ref>+blake3-<64-hex>) constructed from ref and the verified BLAKE3 digest.",
			},
			"status": schema.StringAttribute{
				Computed:    true,
				Description: "Commitment status: verified, absent, stale, unsupported, malformed, or digest_mismatch.",
			},
			"verified": schema.BoolAttribute{
				Computed:    true,
				Description: "True if and only if status == \"verified\".",
			},
			"ancestry_kind": schema.StringAttribute{
				Computed:    true,
				Description: "Ancestry coverage: \"complete_to_roots\" or \"shallow_boundary\".",
			},
			"shallow_grafts": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
				Description: "Sorted unique 40-hex SHA-1 OIDs of .git/shallow grafts reached during verification.",
			},
			"carrying_commits": schema.Int64Attribute{
				Computed:    true,
				Description: "Number of carrying commits verified in the walk.",
			},
			"plain_commits": schema.Int64Attribute{
				Computed:    true,
				Description: "Number of non-carrying commits walked.",
			},
			"legacy_sha1_gitlinks": schema.Int64Attribute{
				Computed:    true,
				Description: "Submodule gitlinks encoded with legacy 0x01 || sha1[20] (partial coverage).",
			},
			"asserted_blake3_gitlinks": schema.Int64Attribute{
				Computed:    true,
				Description: "Submodule gitlinks encoded with 0x02 || sub_b3 via bolt-gitlink headers.",
			},
			"verified_submodules": schema.Int64Attribute{
				Computed:    true,
				Description: "Submodules whose own raw objects were independently verified locally.",
			},
			"unknown_companion_algorithms": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
				Description: "Sorted unique unrecognized bolt-* algorithm tokens present alongside recognized headers.",
			},
		},
	}
}

func (d *commitDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if cfg := providerConfigFrom(req.ProviderData, &resp.Diagnostics); cfg != nil {
		d.cfg = cfg
	}
}

func resolvePolicyAndShallow(
	cfg *ProviderConfig,
	policyVal types.String,
	shallowVal types.Bool,
	diags *diag.Diagnostics,
) (missingPolicy string, allowShallow bool) {
	missingPolicy = cfg.DefaultMissingPolicy
	if !policyVal.IsNull() && !policyVal.IsUnknown() && policyVal.ValueString() != "" {
		missingPolicy = policyVal.ValueString()
	}
	if missingPolicy != "error" && missingPolicy != "warn" && missingPolicy != "ignore" {
		diags.AddError("Invalid missing_policy", fmt.Sprintf("expected \"error\", \"warn\", or \"ignore\", got %q", missingPolicy))
		return "", false
	}
	allowShallow = cfg.DefaultAllowShallow
	if !shallowVal.IsNull() && !shallowVal.IsUnknown() {
		allowShallow = shallowVal.ValueBool()
	}
	return missingPolicy, allowShallow
}

// resolveVerifyInputs validates and reconciles ref pin, expect_blake3, missing_policy, and allow_shallow.
func resolveVerifyInputs(
	cfg *ProviderConfig,
	refStr string,
	expectStr types.String,
	policyVal types.String,
	shallowVal types.Bool,
) (wantDigest *gitbolt.Digest, missingPolicy string, allowShallow bool, parsedRef gitbolt.ParsedDigestBoundRef, diags diag.Diagnostics) {
	var err error
	parsedRef, err = gitbolt.ParseDigestBoundRef(refStr)
	if err != nil {
		diags.AddError("Invalid ref / digest-bound identifier", err.Error())
		return
	}
	var explicit *gitbolt.Digest
	if !expectStr.IsNull() && !expectStr.IsUnknown() && expectStr.ValueString() != "" {
		d, err := gitbolt.ParseDigest(expectStr.ValueString())
		if err != nil {
			diags.AddError("Invalid expect_blake3", err.Error())
			return
		}
		explicit = &d
	}
	wantDigest, err = gitbolt.AgreeDigest(parsedRef.Digest, explicit)
	if err != nil {
		diags.AddError("Conflicting BLAKE3 expectations", err.Error())
		return
	}
	missingPolicy, allowShallow = resolvePolicyAndShallow(cfg, policyVal, shallowVal, &diags)
	return
}

type verifiedCommit struct {
	repo      *gitbolt.GitRepo
	commitOID gitbolt.OID
	report    *gitbolt.VerifyReport
	parsedRef gitbolt.ParsedDigestBoundRef
}

func openAndVerifyCommit(
	ctx context.Context,
	cfg *ProviderConfig,
	repoSpec, refStr string,
	expectStr, policyVal types.String,
	shallowVal types.Bool,
	verifySubmodules bool,
	diags *diag.Diagnostics,
) *verifiedCommit {
	wantDigest, missingPolicy, allowShallow, parsedRef, inDiags := resolveVerifyInputs(cfg, refStr, expectStr, policyVal, shallowVal)
	diags.Append(inDiags...)
	if diags.HasError() {
		return nil
	}

	repo, resolvedRef, err := gitbolt.OpenOrFetch(ctx, cfg.GitBinary, repoSpec, refStr, parsedRef.BaseRef, allowShallow)
	if err != nil {
		diags.AddError("Failed to open or fetch repository", err.Error())
		return nil
	}

	rawOID, err := repo.RevParse(ctx, resolvedRef)
	if err != nil {
		repo.Close()
		diags.AddError("Failed to resolve ref", err.Error())
		return nil
	}
	commitOID, isCommit, err := gitbolt.PeelToCommit(repo, rawOID)
	if err != nil {
		repo.Close()
		diags.AddError("Failed to peel ref to commit", err.Error())
		return nil
	}
	if !isCommit {
		repo.Close()
		diags.AddError("Ref does not peel to a commit", fmt.Sprintf("ref %q resolved to non-commit object %s", refStr, rawOID.Hex()))
		return nil
	}

	ck := gitbolt.NewContextKeys()
	rep, err := gitbolt.InspectCommitChain(repo, ck, commitOID, wantDigest, allowShallow, true)
	if err != nil {
		repo.Close()
		diags.AddError("Git object store error during verification", err.Error())
		return nil
	}
	if verifySubmodules && rep.Status == gitbolt.StatusVerified {
		if err := gitbolt.VerifyCheckedOutSubmodules(ctx, repo, ck, rep, allowShallow); err != nil {
			repo.Close()
			diags.AddError("Submodule verification failed", err.Error())
			return nil
		}
	}
	if !enforceCommitPolicy(refStr, rep, wantDigest, missingPolicy, diags) {
		repo.Close()
		return nil
	}
	return &verifiedCommit{repo: repo, commitOID: commitOID, report: rep, parsedRef: parsedRef}
}

func formatDigestBoundRef(baseRef string, rep *gitbolt.VerifyReport) (b3Hex, boundRef string) {
	if rep.Digest == nil {
		return "", ""
	}
	b3Hex = rep.Digest.Hex()
	if strings.ContainsAny(baseRef, " \t\r\n^~:") || strings.Contains(baseRef, "..") {
		baseRef = rep.CommitOID.Hex()
	}
	if br, err := gitbolt.BindDigestRef(baseRef, b3Hex); err == nil {
		boundRef = br
	}
	return b3Hex, boundRef
}

// enforceCommitPolicy checks report against missing_policy and any explicit/ref digest pin.
func enforceCommitPolicy(refStr string, rep *gitbolt.VerifyReport, wantDigest *gitbolt.Digest, missingPolicy string, diags *diag.Diagnostics) bool {
	if rep.Status == gitbolt.StatusDigestMismatch || rep.Status == gitbolt.StatusMalformed {
		diags.AddError(
			fmt.Sprintf("git-bolt verification failed (%s)", rep.Status),
			fmt.Sprintf("ref %q (commit %s): %s", refStr, rep.CommitOID.Hex(), rep.StatusDetail),
		)
		return false
	}
	if wantDigest != nil {
		if rep.Digest == nil {
			diags.AddError(
				"Cannot verify BLAKE3 digest pin",
				fmt.Sprintf("ref %q requires BLAKE3 digest %s, but tip digest could not be computed (shallow boundary)", refStr, wantDigest.Hex()),
			)
			return false
		}
		if *rep.Digest != *wantDigest {
			diags.AddError(
				"BLAKE3 digest pin mismatch",
				fmt.Sprintf("ref %q expected %s, got %s", refStr, wantDigest.Hex(), rep.Digest.Hex()),
			)
			return false
		}
	}
	if rep.Status != gitbolt.StatusVerified {
		switch missingPolicy {
		case "error":
			diags.AddError(
				fmt.Sprintf("Commit lacks verified git-bolt commitment (status: %s)", rep.Status),
				fmt.Sprintf("ref %q (commit %s) has status %q under missing_policy=\"error\". Attach git-bolt headers or set missing_policy=\"ignore\"/\"warn\" for transparent adoption.", refStr, rep.CommitOID.Hex(), rep.Status),
			)
			return false
		case "warn":
			diags.AddWarning(
				fmt.Sprintf("Commit lacks verified git-bolt commitment (status: %s)", rep.Status),
				fmt.Sprintf("ref %q (commit %s) has status %q (allowed under missing_policy=\"warn\").", refStr, rep.CommitOID.Hex(), rep.Status),
			)
		}
	}
	return true
}

func (d *commitDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data commitDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	verifySubs := !data.VerifySubmodules.IsNull() && !data.VerifySubmodules.IsUnknown() && data.VerifySubmodules.ValueBool()
	vc := openAndVerifyCommit(
		ctx, d.cfg, data.Repository.ValueString(), data.Ref.ValueString(),
		data.ExpectBlake3, data.MissingPolicy, data.AllowShallow, verifySubs, &resp.Diagnostics,
	)
	if vc == nil {
		return
	}
	defer vc.repo.Close()
	rep := vc.report

	b3Hex, boundRef := formatDigestBoundRef(vc.parsedRef.BaseRef, rep)
	idVal := gitbolt.CanonicalProfileID + ":" + rep.CommitOID.Hex()
	if b3Hex != "" {
		idVal = gitbolt.CanonicalProfileID + ":" + b3Hex
	}

	graftHexes := make([]string, len(rep.ShallowGrafts))
	for i, g := range rep.ShallowGrafts {
		graftHexes[i] = g.Hex()
	}
	graftsList, d1 := types.ListValueFrom(ctx, types.StringType, graftHexes)
	resp.Diagnostics.Append(d1...)
	unkList, d2 := types.ListValueFrom(ctx, types.StringType, rep.UnknownCompanionAlgorithms)
	resp.Diagnostics.Append(d2...)
	if resp.Diagnostics.HasError() {
		return
	}

	data.ID = types.StringValue(idVal)
	data.Profile = types.StringValue(gitbolt.CanonicalProfileID)
	data.CommitSHA1 = types.StringValue(rep.CommitOID.Hex())
	data.Blake3 = types.StringValue(b3Hex)
	data.DigestBoundRef = types.StringValue(boundRef)
	data.Status = types.StringValue(string(rep.Status))
	data.Verified = types.BoolValue(rep.Status == gitbolt.StatusVerified)
	data.AncestryKind = types.StringValue(string(rep.AncestryKind))
	data.ShallowGrafts = graftsList
	data.CarryingCommits = types.Int64Value(rep.CarryingCommits)
	data.PlainCommits = types.Int64Value(rep.PlainCommits)
	data.LegacySHA1Gitlinks = types.Int64Value(rep.Submodules.LegacySHA1Gitlinks)
	data.AssertedBlake3Gitlinks = types.Int64Value(rep.Submodules.AssertedBlake3Gitlinks)
	data.VerifiedSubmodules = types.Int64Value(rep.Submodules.VerifiedSubmodules)
	data.UnknownCompanionAlgorithms = unkList

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
