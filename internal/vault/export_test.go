package vault

import "time"

// SetAfterFirstInitRecord installs hook and returns a func restoring the previous one.
func SetAfterFirstInitRecord(hook func()) (restore func()) {
	prev := afterFirstInitRecord
	afterFirstInitRecord = hook
	return func() { afterFirstInitRecord = prev }
}

// SetBeforeWriterLock installs hook and returns a func restoring the previous one.
func SetBeforeWriterLock(hook func()) (restore func()) {
	prev := beforeWriterLock
	beforeWriterLock = hook
	return func() { beforeWriterLock = prev }
}

// SetBusyTimeout makes databases opened from now on wait d for the writer lock, and returns a func restoring the previous wait.
func SetBusyTimeout(d time.Duration) (restore func()) {
	prev := busyTimeout
	busyTimeout = d
	return func() { busyTimeout = prev }
}

// SetAfterSnapshotClients installs hook, run between the client and account reads of Snapshot, and returns a func restoring the previous one.
func SetAfterSnapshotClients(hook func()) (restore func()) {
	prev := afterSnapshotClients
	afterSnapshotClients = hook
	return func() { afterSnapshotClients = prev }
}

// SetCallPurgeBatch makes purges remove at most n rows per transaction, and returns a func restoring the previous size.
func SetCallPurgeBatch(n int) (restore func()) {
	prev := callPurgeBatch
	callPurgeBatch = n
	return func() { callPurgeBatch = prev }
}
