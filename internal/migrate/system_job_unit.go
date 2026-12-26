package migrate

const NativeSystemJobUnitName = "onyx-panel-system-job.service"
const NativeSystemJobTimerName = "onyx-panel-system-job.timer"

func NativeSystemJobUnitContent() string {
	return unitService("Onyx Panel durable system job", "network-online.target", "", `Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/opt/onyx-next/current/bin/onyx-helper system-job
TimeoutStartSec=420
NoNewPrivileges=true
PrivateTmp=true
`, false)
}
func NativeSystemJobTimerContent() string {
	return `[Unit]
Description=Dispatch durably acknowledged Onyx system jobs

[Timer]
OnBootSec=15s
OnUnitInactiveSec=5s
AccuracySec=1s
Unit=onyx-panel-system-job.service

[Install]
WantedBy=timers.target
`
}
