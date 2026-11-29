package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/gitbolt"
)

var (
	_ datasource.DataSource              = &fsckDataSource{}
	_ datasource.DataSourceWithConfigure = &fsckDataSource{}
)

type fsckDataSource struct {
	cfg *ProviderConfig
}

type fsckDataSourceModel struct {
	ID            types.String `tfsdk:"id"`
	Repository    types.String `tfsdk:"repository"`
	MissingPolicy types.String `tfsdk:"missing_policy"`
	AllowShallow  types.Bool   `tfsdk:"allow_shallow"`
	RefsChecked   types.Int64  `tfsdk:"refs_checked"`
	CarryingRefs  types.Int64  `tfsdk:"carrying_refs"`
	PlainRefs     types.Int64  `tfsdk:"plain_refs"`
	BoundRefs     types.Int64  `tfsdk:"bound_refs"`
	ShallowRefs   types.Int64  `tfsdk:"shallow_refs"`
	Warnings      types.List   `tfsdk:"warnings"`
}

func NewFsckDataSource() datasource.DataSource {
	return &fsckDataSource{}
}

func (d *fsckDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_fsck"
}

func (d *fsckDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Verifies every commit-reaching ref in a local Git repository using a shared VerifySession, enforcing all digest-bound tags (<ref>+blake3-<64-hex>) unconditionally.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "Absolute git-dir path of the verified repository.",
			},
			"repository": schema.StringAttribute{
				Required:    true,
				Description: "Local path to a Git repository.",
			},
			"missing_policy": schema.StringAttribute{
				Optional:    true,
				Description: "Policy for plain/stale/unsupported refs: \"error\", \"warn\", or \"ignore\" (defaults to provider default_missing_policy).",
			},
			"allow_shallow": schema.BoolAttribute{
				Optional:    true,
				Description: "Allow verification to stop at .git/shallow grafts (defaults to provider default_allow_shallow).",
			},
			"refs_checked": schema.Int64Attribute{
				Computed:    true,
				Description: "Total commit-reaching refs verified.",
			},
			"carrying_refs": schema.Int64Attribute{
				Computed:    true,
				Description: "Refs whose tip commit is verified carrying git-bolt headers.",
			},
			"plain_refs": schema.Int64Attribute{
				Computed:    true,
				Description: "Refs whose tip commit lacked verified git-bolt headers.",
			},
			"bound_refs": schema.Int64Attribute{
				Computed:    true,
				Description: "Refs carrying +blake3-<64-hex> digest-bound pins verified in this pass.",
			},
			"shallow_refs": schema.Int64Attribute{
				Computed:    true,
				Description: "Refs whose ancestry terminated at a .git/shallow graft.",
			},
			"warnings": schema.ListAttribute{
				ElementType: types.StringType,
				Computed:    true,
				Description: "Warnings emitted under missing_policy=\"warn\".",
			},
		},
	}
}

func (d *fsckDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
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

func (d *fsckDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data fsckDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policy := d.cfg.DefaultMissingPolicy
	if !data.MissingPolicy.IsNull() && !data.MissingPolicy.IsUnknown() && data.MissingPolicy.ValueString() != "" {
		policy = data.MissingPolicy.ValueString()
	}
	allowShallow := d.cfg.DefaultAllowShallow
	if !data.AllowShallow.IsNull() && !data.AllowShallow.IsUnknown() {
		allowShallow = data.AllowShallow.ValueBool()
	}

	repo, err := gitbolt.OpenLocal(ctx, d.cfg.GitBinary, data.Repository.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Failed to open local repository", err.Error())
		return
	}
	defer repo.Close()

	sum, err := gitbolt.FsckRepo(ctx, repo, policy, allowShallow)
	if err != nil {
		resp.Diagnostics.AddError("git-bolt fsck failed", err.Error())
		return
	}
	for _, w := range sum.Warnings {
		resp.Diagnostics.AddWarning("git-bolt fsck warning", w)
	}

	warningsList, diags := types.ListValueFrom(ctx, types.StringType, sum.Warnings)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	data.ID = types.StringValue(repo.GitDir)
	data.RefsChecked = types.Int64Value(sum.RefsChecked)
	data.CarryingRefs = types.Int64Value(sum.CarryingRefs)
	data.PlainRefs = types.Int64Value(sum.PlainRefs)
	data.BoundRefs = types.Int64Value(sum.BoundRefs)
	data.ShallowRefs = types.Int64Value(sum.ShallowRefs)
	data.Warnings = warningsList

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
