//go:build linux

package main

import (
	"os"
	"strconv"
	"strings"
)

// loadAverage1 returns the 1-minute load average, or 0 when unreadable.
func loadAverage1() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	field := strings.Fields(string(data))
	if len(field) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(field[0], 64)
	if err != nil {
		return 0
	}
	return v
}
