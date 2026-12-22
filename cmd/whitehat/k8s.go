package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
)

// cmdCollectK8s reads the cluster it runs in. It is the command of the pod
// that deploy/k8s-collector sets up, and of nothing else: outside a cluster
// there is no service account, and it says so and stops.
func cmdCollectK8s(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect-k8s", flag.ExitOnError)
	host := fs.String("host", "", "the cluster's name in the charter")
	inbox := fs.String("inbox", "/inbox", "the folder the snapshot is written into: the k8s-inbox folder of the environment, mounted into the pod")
	out := fs.String("o", "", "output file instead of -inbox (- for stdout)")
	timeout := fs.Duration("timeout", 60*time.Second, "time limit for each request")
	list := fs.Bool("list", false, "print every request this collector can make and exit")
	parse(fs, args)

	if *list {
		fmt.Println("Each line is one GET request to the API of the cluster the pod runs in. Nothing else can be asked.")
		fmt.Println()
		fmt.Println("k8s_version: the version of Kubernetes\n  GET /version")
		fmt.Println()
		for _, q := range collect.K8sPack {
			fmt.Printf("%s: %s\n  GET %s\n\n", q.Table, q.Why, q.Path)
		}
		fmt.Println("Kept from each object: names, images, and the settings that say how far a pod reaches. Never kept, and never asked for: secrets, ConfigMaps, and the environment variables, arguments and commands of containers.")
		return nil
	}
	name := strings.ToLower(*host)
	if name == "" {
		return errors.New("pass -host <the cluster's name in the charter>")
	}
	fmt.Fprintln(os.Stderr, "whitehat collect-k8s: read-only inventory of this cluster, GET requests only")
	s, err := collect.RunK8s(ctx, collect.K8sOptions{Host: name, Version: Version, Timeout: *timeout, Stderr: os.Stderr})
	if err != nil {
		return err
	}
	path := *out
	if path == "" {
		path = filepath.Join(*inbox, fmt.Sprintf("%s-%s.json", s.Host, s.CollectedAt.Format("20060102T150405Z")))
	}
	if err := s.Save(path); err != nil {
		return err
	}
	if path != "-" {
		fmt.Fprintf(os.Stderr, "wrote %s (cluster %s, %d tables)\n", path, s.Host, len(s.Tables))
	}
	return nil
}

// takeInK8s files the cluster snapshots that wait in the environment's inbox
// (see collect.ImportK8s). It runs before anything reads the inventory folder.
func takeInK8s(env string, c *charter.Charter, now time.Time) {
	imported, problems := collect.ImportK8s(env, func(host string) bool {
		h, ok := c.Host(host)
		return ok && h.Collector == "k8s"
	}, now)
	for _, p := range imported {
		fmt.Fprintln(os.Stderr, "took in a cluster's inventory:", p)
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "cluster inventory refused:", feeds.Clean(p))
	}
}
