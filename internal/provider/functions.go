package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/function"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/blake3"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/gitbolt"
)

// --- 1. provider::gitbolt::bind_ref(ref, blake3_digest) -> "<ref>+blake3-<64-hex>" ---

type bindRefFunction struct{}

func NewBindRefFunction() function.Function { return &bindRefFunction{} }

func (f *bindRefFunction) Metadata(_ context.Context, _ function.MetadataRequest, resp *function.MetadataResponse) {
	resp.Name = "bind_ref"
}

func (f *bindRefFunction) Definition(_ context.Context, _ function.DefinitionRequest, resp *function.DefinitionResponse) {
	resp.Definition = function.Definition{
		Summary:     "Construct a digest-bound identifier (<ref>+blake3-<64-hex>).",
		Description: "Appends +blake3-<64-hex> to a ref or tag name, validating lowercase 64-hex digest syntax and preventing conflicting double-binding.",
		Parameters: []function.Parameter{
			function.StringParameter{Name: "ref", Description: "Base Git ref or tag name (e.g. \"v1.2.3\")."},
			function.StringParameter{Name: "blake3_digest", Description: "64-character lowercase hex BLAKE3 digest."},
		},
		Return: function.StringReturn{},
	}
}

func (f *bindRefFunction) Run(ctx context.Context, req function.RunRequest, resp *function.RunResponse) {
	var ref, digest string
	resp.Error = function.ConcatFuncErrors(resp.Error, req.Arguments.Get(ctx, &ref, &digest))
	if resp.Error != nil {
		return
	}
	bound, err := gitbolt.BindDigestRef(ref, digest)
	if err != nil {
		resp.Error = function.NewFuncError(err.Error())
		return
	}
	resp.Error = function.ConcatFuncErrors(resp.Error, resp.Result.Set(ctx, bound))
}

// --- 2. provider::gitbolt::parse_ref(ref) -> { base_ref, blake3, is_bound } ---

type parseRefFunction struct{}

func NewParseRefFunction() function.Function { return &parseRefFunction{} }

var parseRefReturnTypes = map[string]attr.Type{
	"base_ref": types.StringType,
	"blake3":   types.StringType,
	"is_bound": types.BoolType,
}

func (f *parseRefFunction) Metadata(_ context.Context, _ function.MetadataRequest, resp *function.MetadataResponse) {
	resp.Name = "parse_ref"
}

func (f *parseRefFunction) Definition(_ context.Context, _ function.DefinitionRequest, resp *function.DefinitionResponse) {
	resp.Definition = function.Definition{
		Summary:     "Parse a Git ref or tag and extract any +blake3-<64-hex> digest-bound pin.",
		Description: "Validates SPEC.md §4 digest-bound identifier rules, returning { base_ref, blake3, is_bound } and rejecting malformed or conflicting pins.",
		Parameters: []function.Parameter{
			function.StringParameter{Name: "ref", Description: "Git ref or tag string to parse."},
		},
		Return: function.ObjectReturn{AttributeTypes: parseRefReturnTypes},
	}
}

func (f *parseRefFunction) Run(ctx context.Context, req function.RunRequest, resp *function.RunResponse) {
	var ref string
	resp.Error = function.ConcatFuncErrors(resp.Error, req.Arguments.Get(ctx, &ref))
	if resp.Error != nil {
		return
	}
	parsed, err := gitbolt.ParseDigestBoundRef(ref)
	if err != nil {
		resp.Error = function.NewFuncError(err.Error())
		return
	}
	b3Val := types.StringNull()
	if parsed.Digest != nil {
		b3Val = types.StringValue(parsed.Digest.Hex())
	}
	obj, diags := types.ObjectValue(parseRefReturnTypes, map[string]attr.Value{
		"base_ref": types.StringValue(parsed.BaseRef),
		"blake3":   b3Val,
		"is_bound": types.BoolValue(parsed.IsBound),
	})
	if diags.HasError() {
		resp.Error = function.FuncErrorFromDiags(ctx, diags)
		return
	}
	resp.Error = function.ConcatFuncErrors(resp.Error, resp.Result.Set(ctx, obj))
}

// --- 3. provider::gitbolt::verify_ref(ref, expected_blake3) -> ref ---

type verifyRefFunction struct{}

func NewVerifyRefFunction() function.Function { return &verifyRefFunction{} }

func (f *verifyRefFunction) Metadata(_ context.Context, _ function.MetadataRequest, resp *function.MetadataResponse) {
	resp.Name = "verify_ref"
}

func (f *verifyRefFunction) Definition(_ context.Context, _ function.DefinitionRequest, resp *function.DefinitionResponse) {
	resp.Definition = function.Definition{
		Summary:     "Assert that a digest-bound ref carries a +blake3-<64-hex> pin matching expected_blake3.",
		Description: "Returns ref unchanged when its embedded BLAKE3 pin matches expected_blake3; fails the plan otherwise.",
		Parameters: []function.Parameter{
			function.StringParameter{Name: "ref", Description: "Digest-bound ref string."},
			function.StringParameter{Name: "expected_blake3", Description: "64-character lowercase hex expected BLAKE3 digest."},
		},
		Return: function.StringReturn{},
	}
}

func (f *verifyRefFunction) Run(ctx context.Context, req function.RunRequest, resp *function.RunResponse) {
	var ref, expected string
	resp.Error = function.ConcatFuncErrors(resp.Error, req.Arguments.Get(ctx, &ref, &expected))
	if resp.Error != nil {
		return
	}
	if _, err := gitbolt.VerifyDigestBoundRef(ref, expected); err != nil {
		resp.Error = function.NewFuncError(err.Error())
		return
	}
	resp.Error = function.ConcatFuncErrors(resp.Error, resp.Result.Set(ctx, ref))
}

// --- 4. provider::gitbolt::blake3(input) -> 64-hex digest ---

type blake3Function struct{}

func NewBlake3Function() function.Function { return &blake3Function{} }

func (f *blake3Function) Metadata(_ context.Context, _ function.MetadataRequest, resp *function.MetadataResponse) {
	resp.Name = "blake3"
}

func (f *blake3Function) Definition(_ context.Context, _ function.DefinitionRequest, resp *function.DefinitionResponse) {
	resp.Definition = function.Definition{
		Summary:     "Compute the 64-hex plain BLAKE3 digest of a UTF-8 string.",
		Description: "Computes the 256-bit BLAKE3 hash of input encoded as lowercase ASCII hex.",
		Parameters: []function.Parameter{
			function.StringParameter{Name: "input", Description: "String to hash."},
		},
		Return: function.StringReturn{},
	}
}

func (f *blake3Function) Run(ctx context.Context, req function.RunRequest, resp *function.RunResponse) {
	var input string
	resp.Error = function.ConcatFuncErrors(resp.Error, req.Arguments.Get(ctx, &input))
	if resp.Error != nil {
		return
	}
	sum := blake3.Sum256([]byte(input))
	resp.Error = function.ConcatFuncErrors(resp.Error, resp.Result.Set(ctx, gitbolt.EncodeHex(sum[:])))
}

// --- 5. provider::gitbolt::blake3_file(path) -> 64-hex digest ---

type blake3FileFunction struct{}

func NewBlake3FileFunction() function.Function { return &blake3FileFunction{} }

func (f *blake3FileFunction) Metadata(_ context.Context, _ function.MetadataRequest, resp *function.MetadataResponse) {
	resp.Name = "blake3_file"
}

func (f *blake3FileFunction) Definition(_ context.Context, _ function.DefinitionRequest, resp *function.DefinitionResponse) {
	resp.Definition = function.Definition{
		Summary:     "Compute the 64-hex plain BLAKE3 digest of a local file.",
		Description: "Streams a local file and returns its 256-bit BLAKE3 hash encoded as lowercase ASCII hex.",
		Parameters: []function.Parameter{
			function.StringParameter{Name: "path", Description: "Path to the local file."},
		},
		Return: function.StringReturn{},
	}
}

func (f *blake3FileFunction) Run(ctx context.Context, req function.RunRequest, resp *function.RunResponse) {
	var path string
	resp.Error = function.ConcatFuncErrors(resp.Error, req.Arguments.Get(ctx, &path))
	if resp.Error != nil {
		return
	}
	fh, err := os.Open(path)
	if err != nil {
		resp.Error = function.NewFuncError(err.Error())
		return
	}
	defer fh.Close()
	sum, err := blake3.SumReader(fh)
	if err != nil {
		resp.Error = function.NewFuncError(err.Error())
		return
	}
	resp.Error = function.ConcatFuncErrors(resp.Error, resp.Result.Set(ctx, gitbolt.EncodeHex(sum[:])))
}
