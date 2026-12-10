package nemesiis

import "testing"

func TestLTSCOf(t *testing.T) {
	for ref, want := range map[string]int{
		"mcr.microsoft.com/dotnet/framework/aspnet:4.8-20261208-windowsservercore-ltsc2019": 17763,
		"mcr.microsoft.com/dotnet/framework/aspnet:4.8.1-windowsservercore-ltsc2025":        26100,
		"mcr.microsoft.com/dotnet/framework/aspnet:4.8":                                     0,
		"mcr.microsoft.com/dotnet/framework/aspnet:4.8-windowsservercore-ltsc20199":         0,
	} {
		if got := ltscOf(ref); got != want {
			t.Errorf("%s: %d", ref, got)
		}
	}
}
