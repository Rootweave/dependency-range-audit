// Reads JSON [[a, b], ...] on stdin; prints [[validA, validB, compare], ...] with golang.org/x/mod/semver.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"golang.org/x/mod/semver"
)

func main() {
	var pairs [][2]string
	if err := json.NewDecoder(os.Stdin).Decode(&pairs); err != nil {
		panic(err)
	}
	out := make([][3]int, len(pairs))
	for i, p := range pairs {
		a, b := 0, 0
		if semver.IsValid(p[0]) {
			a = 1
		}
		if semver.IsValid(p[1]) {
			b = 1
		}
		out[i] = [3]int{a, b, semver.Compare(p[0], p[1])}
	}
	enc, _ := json.Marshal(out)
	fmt.Println(string(enc))
}
