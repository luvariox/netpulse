package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func init() {
	// The Win32 message loop must stay on the main OS thread.
	runtime.LockOSThread()
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func setAutostart(on bool) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		err := k.DeleteValue("NetPulse")
		if err == registry.ErrNotExist {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue("NetPulse", `"`+exe+`"`)
}

func autostartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue("NetPulse")
	if err != nil {
		return false
	}
	exe, _ := os.Executable()
	return v == `"`+exe+`"`
}

func singleInstance() bool {
	name, _ := windows.UTF16PtrFromString(`Local\NetPulseSingleInstance`)
	h, err := windows.CreateMutex(nil, false, name)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return false
	}
	_ = unsafe.Pointer(nil)
	return true
}

func main() {
	// Keep memory small: a gentle GC target suits a long-running background tool.
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(64 << 20)

	base := baseDir()
	dataDir := filepath.Join(base, "data")
	os.MkdirAll(dataDir, 0o755)
	if lf, err := os.OpenFile(filepath.Join(dataDir, "netpulse.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		if st, _ := lf.Stat(); st != nil && st.Size() > 2<<20 {
			lf.Truncate(0)
		}
		log.SetOutput(lf)
	}
	cfgPath := filepath.Join(base, "config.json")
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		bad := cfgPath + ".broken-" + time.Now().Format("20060102-150405")
		os.Rename(cfgPath, bad)
		messageBox("NetPulse", "config.json could not be read:\n"+err.Error()+"\n\nIt was renamed to "+filepath.Base(bad)+" and default settings are being used.")
		cfg = defaultConfig()
		saveConfig(cfgPath, cfg)
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/", cfg.DashboardPort)

	if !singleInstance() {
		openURL(url)
		return
	}
	if cfg.StartWithWindows != autostartEnabled() {
		if err := setAutostart(cfg.StartWithWindows); err != nil {
			log.Printf("autostart: %v", err)
		}
	}

	store := NewStore(dataDir)
	eng := NewEngine(cfg, cfgPath, store)

	ln, err := listen(cfg.DashboardPort)
	if err != nil {
		messageBox("NetPulse", fmt.Sprintf("Port %d is already in use, so the dashboard can't start.\nChange \"dashboardPort\" in %s and restart NetPulse.\n\nMonitoring and the tray icon will still run.", cfg.DashboardPort, cfgPath))
	} else {
		srv := &http.Server{Handler: eng.Handler(cfg.DashboardPort), ReadHeaderTimeout: 5 * time.Second}
		go srv.Serve(ln)
	}

	tray := NewTray(func() []MenuItem {
		st := eng.State()
		paused := eng.Paused()
		head := st.Diag.Headline
		if len([]rune(head)) > 60 {
			head = string([]rune(head)[:60]) + "…"
		}
		items := []MenuItem{
			{Label: "NetPulse — " + head, Disabled: true},
		}
		if st.Net.Name != "" {
			items = append(items, MenuItem{Label: "Network: " + st.Net.Name + "  ·  " + st.Net.PublicIP, Disabled: true})
		}
		items = append(items,
			MenuItem{Label: "-"},
			MenuItem{Label: "Open dashboard", OnClick: func() { openURL(url) }},
			MenuItem{Label: "Run speed && bufferbloat test", Disabled: st.Speed.Running, OnClick: func() {
				if eng.speed.Start("tray") {
					openURL(url + "#speed")
				}
			}},
			MenuItem{Label: "Pause monitoring", Checked: paused, OnClick: func() { eng.SetPaused(!paused) }},
			MenuItem{Label: "Notifications", Checked: eng.Config().Notify.Enabled, OnClick: func() {
				c := eng.Config()
				c.Notify.Enabled = !c.Notify.Enabled
				eng.ApplyConfig(c)
			}},
			MenuItem{Label: "Start with Windows", Checked: autostartEnabled(), OnClick: func() {
				c := eng.Config()
				c.StartWithWindows = !autostartEnabled()
				if err := setAutostart(c.StartWithWindows); err == nil {
					eng.ApplyConfig(c)
				}
			}},
			MenuItem{Label: "Open data folder", OnClick: func() { openURL(dataDir) }},
			MenuItem{Label: "-"},
			MenuItem{Label: "Quit NetPulse", OnClick: func() { theTray.Quit() }},
		)
		return items
	}, func() { openURL(url) })

	eng.onState = tray.SetState
	eng.notify = tray.Notify
	eng.events.Add("info", "start", "", "NetPulse started", fmt.Sprintf("Version %s · data in %s", appVersion, dataDir), 0, "")
	eng.Run()
	if cfg.OpenDashboardOnStart {
		go func() { time.Sleep(1500 * time.Millisecond); openURL(url) }()
	}
	tray.Run() // blocks until Quit
	eng.saveBaselines()
	store.Close()
}
