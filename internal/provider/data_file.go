package provider

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/blake3"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/gitbolt"
)

var (
	_ datasource.DataSource              = &fileDataSource{}
	_ datasource.DataSourceWithConfigure = &fileDataSource{}
)

type fileDataSource struct {
	cfg *ProviderConfig
}

type fileDataSourceModel struct {
	ID             types.String `tfsdk:"id"`
	Repository     types.String `tfsdk:"repository"`
	Ref            types.String `tfsdk:"ref"`
	Path           types.String `tfsdk:"path"`
	ExpectBlake3   types.String `tfsdk:"expect_blake3"`
	MissingPolicy  types.String `tfsdk:"missing_policy"`
	AllowShallow   types.Bool   `tfsdk:"allow_shallow"`
	Content        types.String `tfsdk:"content"`
	ContentBase64  types.String `tfsdk:"content_base64"`
	ContentBlake3  types.String `tfsdk:"content_blake3"`
	FileMode       types.String `tfsdk:"file_mode"`
	CommitSHA1     types.String `tfsdk:"commit_sha1"`
	CommitBlake3   types.String `tfsdk:"commit_blake3"`
	DigestBoundRef types.String `tfsdk:"digest_bound_ref"`
	Status         types.String `tfsdk:"status"`
	Verified       types.Bool   `tfsdk:"verified"`
}

func NewFileDataSource() datasource.DataSource {
	return &fileDataSource{}
}

func (d *fileDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_file"
}

func (d *fileDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Verifies a Git commit under git-bolt-blake3-v1 and reads a file directly from that verified commit's Git tree objects (never an unverified working tree).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Canonical file identifier (<commit_blake3>:<path>).",
			},
			"repository": schema.StringAttribute{
				Required:    true,
				Description: "Local Git repository path or remote Git URL.",
			},
			"ref": schema.StringAttribute{
				Required:    true,
				Description: "Git ref or digest-bound identifier (<ref>+blake3-<64-hex>).",
			},
			"path": schema.StringAttribute{
				Required:    true,
				Description: "Repository-relative file path (rejects absolute paths, '..', and symlinks).",
			},
			"expect_blake3": schema.StringAttribute{
				Optional:    true,
				Description: "Optional 64-hex expected b3_commit digest.",
			},
			"missing_policy": schema.StringAttribute{
				Optional:    true,
				Description: "Policy for commits without bolt-* headers: \"error\", \"warn\", or \"ignore\".",
			},
			"allow_shallow": schema.BoolAttribute{
				Optional:    true,
				Description: "Allow verification to stop at .git/shallow grafts.",
			},
			"content": schema.StringAttribute{
				Computed:    true,
				Description: "UTF-8 file content (null if the blob is not valid UTF-8; use content_base64 for binary files).",
			},
			"content_base64": schema.StringAttribute{
				Computed:    true,
				Description: "Base64-encoded raw file bytes.",
			},
			"content_blake3": schema.StringAttribute{
				Computed:    true,
				Description: "Plain 64-hex BLAKE3 digest of the raw file bytes.",
			},
			"file_mode": schema.StringAttribute{
				Computed:    true,
				Description: "Normalized Git octal file mode (e.g. \"100644\" or \"100755\").",
			},
			"commit_sha1": schema.StringAttribute{
				Computed:    true,
				Description: "Verified commit 40-hex SHA-1 OID.",
			},
			"commit_blake3": schema.StringAttribute{
				Computed:    true,
				Description: "Verified commit 64-hex canonical b3_commit digest.",
			},
			"digest_bound_ref": schema.StringAttribute{
				Computed:    true,
				Description: "Digest-bound ref (<base-ref>+blake3-<64-hex>).",
			},
			"status": schema.StringAttribute{
				Computed:    true,
				Description: "Commit commitment status.",
			},
			"verified": schema.BoolAttribute{
				Computed:    true,
				Description: "True if and only if status == \"verified\".",
			},
		},
	}
}

func (d *fileDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	cfg, ok := req.ProviderData.(*ProviderConfig)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type", fmt.Sprintf("expected *ProviderConfig, got %T", req.ProviderData))
		return
	}
	d.cfg = cfg
}

func (d *fileDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data fileDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	wantDigest, missingPolicy, allowShallow, parsedRef, diags := resolveVerifyInputs(
		d.cfg, data.Ref.ValueString(), data.ExpectBlake3, data.MissingPolicy, data.AllowShallow,
	)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	repo, resolvedRef, err := gitbolt.OpenOrFetch(ctx, d.cfg.GitBinary, data.Repository.ValueString(), data.Ref.ValueString(), parsedRef.BaseRef, allowShallow)
	if err != nil {
		resp.Diagnostics.AddError("Failed to open or fetch repository", err.Error())
		return
	}
	defer repo.Close()

	rawOID, err := repo.RevParse(ctx, resolvedRef)
	if err != nil {
		resp.Diagnostics.AddError("Failed to resolve ref", err.Error())
		return
	}
	commitOID, isCommit, err := gitbolt.PeelToCommit(repo, rawOID)
	if err != nil {
		resp.Diagnostics.AddError("Failed to peel ref to commit", err.Error())
		return
	}
	if !isCommit {
		resp.Diagnostics.AddError("Ref does not peel to a commit", fmt.Sprintf("ref %q resolved to non-commit object %s", data.Ref.ValueString(), rawOID.Hex()))
		return
	}

	ck := gitbolt.NewContextKeys()
	rep, err := gitbolt.InspectCommitChain(repo, ck, commitOID, wantDigest, allowShallow, true)
	if err != nil {
		resp.Diagnostics.AddError("Git object store error during verification", err.Error())
		return
	}
	if !enforceCommitPolicy(data.Ref.ValueString(), rep, wantDigest, missingPolicy, &resp.Diagnostics) {
		return
	}

	// Read file directly from the exact verified commitOID (zero TOCTOU).
	rawBytes, mode, err := gitbolt.ReadFileFromCommit(repo, commitOID, data.Path.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to read file from verified commit tree", err.Error())
		return
	}

	plainSum := blake3.Sum256(rawBytes)
	b3Hex := ""
	boundRef := ""
	idPrefix := rep.CommitOID.Hex()
	if rep.Digest != nil {
		b3Hex = rep.Digest.Hex()
		idPrefix = b3Hex
		baseRef := parsedRef.BaseRef
		if strings.ContainsAny(baseRef, " \t\r\n^~:") || strings.Contains(baseRef, "..") {
			baseRef = rep.CommitOID.Hex()
		}
		if br, err := gitbolt.BindDigestRef(baseRef, b3Hex); err == nil {
			boundRef = br
		}
	}

	data.ID = types.StringValue(idPrefix + ":" + data.Path.ValueString())
	if utf8.Valid(rawBytes) {
		data.Content = types.StringValue(string(rawBytes))
	} else {
		data.Content = types.StringNull()
	}
	data.ContentBase64 = types.StringValue(base64.StdEncoding.EncodeToString(rawBytes))
	data.ContentBlake3 = types.StringValue(gitbolt.EncodeHex(plainSum[:]))
	data.FileMode = types.StringValue(mode)
	data.CommitSHA1 = types.StringValue(rep.CommitOID.Hex())
	data.CommitBlake3 = types.StringValue(b3Hex)
	data.DigestBoundRef = types.StringValue(boundRef)
	data.Status = types.StringValue(string(rep.Status))
	data.Verified = types.BoolValue(rep.Status == gitbolt.StatusVerified)

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
