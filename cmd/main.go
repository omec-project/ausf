// SPDX-FileCopyrightText: 2024 Intel Corporation
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

// Command ausf runs the 5G Core Authentication Server Function.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/omec-project/ausf/internal/logger"
	"github.com/omec-project/ausf/internal/service"
	"github.com/urfave/cli/v3"
)

func main() {
	ausf := &service.AUSF{}
	app := &cli.Command{
		Name:      "ausf",
		Usage:     "Authentication Server Function",
		UsageText: "ausf -cfg <ausf_config_file.conf>",
		Flags:     ausf.GetCliCmd(),
		Action: func(_ context.Context, c *cli.Command) error {
			if err := ausf.Initialize(c); err != nil {
				return fmt.Errorf("failed to initialize: %w", err)
			}
			ausf.Start()
			return nil
		},
	}
	logger.AppLog.Infoln(app.Name)
	if err := app.Run(context.Background(), os.Args); err != nil {
		logger.AppLog.Fatalf("AUSF run error: %v", err)
	}
}
