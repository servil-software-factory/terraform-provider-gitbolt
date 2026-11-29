// Command terraform-provider-gitbolt serves the Terraform / OpenTofu provider
// implementing the git-bolt-blake3-v1 integrity strategy and digest-bound
// identifiers (<ref>+blake3-<64-hex>).
package main

import (
	"context"
	"flag"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/provider"
)

var version = "0.1.0-dev"

func main() {
	var debug bool
	flag.BoolVar(&debug, "debug", false, "run provider in debugger attach mode")
	flag.Parse()

	opts := providerserver.ServeOpts{
		Address: "registry.terraform.io/servil-software-factory/gitbolt",
		Debug:   debug,
	}

	if err := providerserver.Serve(context.Background(), provider.New(version), opts); err != nil {
		log.Fatal(err.Error())
	}
}
