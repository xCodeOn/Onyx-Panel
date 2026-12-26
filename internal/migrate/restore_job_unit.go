package migrate

const NativeRestoreJobUnitName = "onyx-panel-restore-job.service"
const NativeRestoreJobTimerName = "onyx-panel-restore-job.timer"

func NativeRestoreJobUnitContent() string {
	return unitService("Onyx Panel durable backup restore", "network-online.target", "", `Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/opt/onyx-next/current/bin/onyx-helper restore-job
TimeoutStartSec=720
NoNewPrivileges=true
PrivateTmp=true
`, false)
}
func NativeRestoreJobTimerContent() string {
	return `[Unit]
Description=Dispatch durably acknowledged Onyx restore jobs

[Timer]
OnBootSec=20s
OnUnitInactiveSec=5s
AccuracySec=1s
Unit=onyx-panel-restore-job.service

[Install]
WantedBy=timers.target
`
}
