// Package provider implements the Terraform / OpenTofu Protocol v6 provider for
// git-bolt-blake3-v1 commit verification and digest-bound identifiers.
package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ provider.Provider              = &GitBoltProvider{}
	_ provider.ProviderWithFunctions = &GitBoltProvider{}
)

// ProviderConfig holds provider-level defaults passed to resources and data sources.
type ProviderConfig struct {
	GitBinary            string
	DefaultMissingPolicy string
	DefaultAllowShallow  bool
}

func providerConfigFrom(providerData any, diags *diag.Diagnostics) *ProviderConfig {
	if providerData == nil {
		return nil
	}
	cfg, ok := providerData.(*ProviderConfig)
	if !ok {
		diags.AddError("Unexpected provider data type", fmt.Sprintf("expected *ProviderConfig, got %T", providerData))
		return nil
	}
	return cfg
}

type GitBoltProvider struct {
	version string
}

type providerModel struct {
	GitBinary            types.String `tfsdk:"git_binary"`
	DefaultMissingPolicy types.String `tfsdk:"default_missing_policy"`
	DefaultAllowShallow  types.Bool   `tfsdk:"default_allow_shallow"`
}

// New returns a constructor function for the gitbolt Terraform/OpenTofu provider.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &GitBoltProvider{version: version}
	}
}

func (p *GitBoltProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "gitbolt"
	resp.Version = p.version
}

func (p *GitBoltProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Verifies Git commits and manages digest-bound identifiers (<ref>+blake3-<64-hex>) under the git-bolt-blake3-v1 specification.",
		Attributes: map[string]schema.Attribute{
			"git_binary": schema.StringAttribute{
				Optional:    true,
				Description: "Path to the git executable (default: \"git\" resolved via PATH).",
			},
			"default_missing_policy": schema.StringAttribute{
				Optional:    true,
				Description: "Default policy when a commit lacks bolt-* headers: \"error\" (default, fail-closed for IaC), \"warn\", or \"ignore\" (transparent Maya/Sam/Dana adoption). Digest-bound refs (+blake3-<64-hex>) and explicit expect_blake3 pins always fail closed regardless of missing_policy.",
			},
			"default_allow_shallow": schema.BoolAttribute{
				Optional:    true,
				Description: "Default for whether verification may stop at .git/shallow grafts (default: false, requiring complete ancestry to root commits).",
			},
		},
	}
}

func (p *GitBoltProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var data providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	cfg := &ProviderConfig{
		GitBinary:            "git",
		DefaultMissingPolicy: "error",
		DefaultAllowShallow:  false,
	}
	if !data.GitBinary.IsNull() && !data.GitBinary.IsUnknown() && data.GitBinary.ValueString() != "" {
		cfg.GitBinary = data.GitBinary.ValueString()
	}
	if !data.DefaultMissingPolicy.IsNull() && !data.DefaultMissingPolicy.IsUnknown() && data.DefaultMissingPolicy.ValueString() != "" {
		pol := data.DefaultMissingPolicy.ValueString()
		if pol != "error" && pol != "warn" && pol != "ignore" {
			resp.Diagnostics.AddError("Invalid default_missing_policy", fmt.Sprintf("expected \"error\", \"warn\", or \"ignore\", got %q", pol))
			return
		}
		cfg.DefaultMissingPolicy = pol
	}
	if !data.DefaultAllowShallow.IsNull() && !data.DefaultAllowShallow.IsUnknown() {
		cfg.DefaultAllowShallow = data.DefaultAllowShallow.ValueBool()
	}

	resp.DataSourceData = cfg
	resp.ResourceData = cfg
}

func (p *GitBoltProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewCommitDataSource,
		NewFileDataSource,
		NewFsckDataSource,
	}
}

func (p *GitBoltProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		NewDigestBoundTagResource,
	}
}

func (p *GitBoltProvider) Functions(_ context.Context) []func() function.Function {
	return []func() function.Function{
		NewBindRefFunction,
		NewParseRefFunction,
		NewVerifyRefFunction,
		NewBlake3Function,
		NewBlake3FileFunction,
	}
}
