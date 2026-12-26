//go:build !darwin

package agent

import "context"

func (*Agent) startRouteRecovery(context.Context) {}
