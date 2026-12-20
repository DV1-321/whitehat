package alarmtest

import (
	"reflect"
	"testing"

	av "whitehat/internal/antivirus"
)

func TestAntivirusOn(t *testing.T) {
	// As Windows Security gives them on a computer where Malwarebytes took
	// over from Microsoft Defender.
	out := "Malwarebytes|397312\r\nMalwarebytes|397312\r\nWindows Defender|393472\r\n"
	got := antivirusOn(out)
	if want := []string{"Malwarebytes", "Malwarebytes"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("on = %v, want %v", got, want)
	}
	if ok, why := av.TestFileTests(got); ok || why == "" {
		t.Errorf("Malwarebytes alone: tested %v (%s)", ok, why)
	}
	// Defender on by itself is tested; lines that are not "name|number" are
	// left out.
	got = antivirusOn("Windows Defender|397568\nnoise\n|397312\nBroken|x\n")
	if want := []string{"Windows Defender"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("on = %v, want %v", got, want)
	}
	if ok, _ := av.TestFileTests(got); !ok {
		t.Error("Defender alone not tested")
	}
}
