//go:build !linux

package main

// loadAverage1 is Linux-only; other platforms rely on the queue and latency
// guards alone.
func loadAverage1() float64 { return 0 }
