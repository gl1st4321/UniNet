package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:generate go run github.com/akavel/rsrc@v0.10.2 -ico frontend/uninet.ico -arch amd64 -o uninet_icon_windows_amd64.syso
//go:embed frontend/*
var embedded embed.FS

func main() {
	service := flag.Bool("service", false, "Run the UniNet Windows service")
	install := flag.Bool("install-service", false, "Install the UniNet Windows service")
	uninstall := flag.Bool("uninstall-service", false, "Remove the UniNet Windows service")
	startup := flag.Bool("startup", false, "Show UniNet when Windows signs in")
	quickPanel := flag.Bool("quick-panel", false, "Open the quick controls")
	flag.Parse()

	switch {
	case *service:
		fatal(runService())
	case *install:
		fatal(installService())
	case *uninstall:
		fatal(uninstallService())
	case *quickPanel:
		fatal(runQuickPanel())
	default:
		assets, err := fs.Sub(embedded, "frontend")
		fatal(err)
		app := &App{}
		app.trayFlags.Store(readTrayFlags())
		app.quick = newQuickController()
		legacy := legacyStartupCommand()
		fatal(wails.Run(&options.App{
			Title: "UniNet", Width: 1120, Height: 760, MinWidth: 560, MinHeight: 540,
			Frameless:        true,
			StartHidden:      app.TrayPreferences().StartHidden && !*startup && !legacy,
			BackgroundColour: options.NewRGB(17, 15, 23),
			AssetServer:      &assetserver.Options{Assets: assets},
			Windows:          &windows.Options{Theme: windows.Dark},
			OnStartup: func(ctx context.Context) {
				app.startup(ctx)
				if legacy {
					_ = app.SetStartup(true)
				}
			},
			OnDomReady:         app.startTray,
			OnBeforeClose:      app.hideToTray,
			OnShutdown:         app.shutdownTray,
			SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "UniNet.Network.Desktop.352B90B5", OnSecondInstanceLaunch: func(options.SecondInstanceData) { app.showFromTray() }},
			Bind:               []interface{}{app},
		}))
	}
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
