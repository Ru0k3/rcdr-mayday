package main

// Kubelet stats/summary parse -> estimator rows. Port of the row
// building in p84.py poll_summary_real:
//   - only pods whose namespace/name is a target become rows
//     (phase87 leg B: same name in two namespaces = two rows,
//     Row.Name = target key ns/name, or bare name for a legacy
//     static target); every other pod's eph usedBytes sums
//     into others_eph for that node (per-node, phase82).
//   - vol = sum of emptyDir volume usedBytes (target's known
//     emptydir_vols if configured, else all volumes except
//     kube-api-access*); has_vol = emptydir list non-empty / vols
//     found.
//   - rootfs/logs from containers (last container wins, as p84),
//     cache = memory usageBytes - rssBytes.
//   - node fs/runtime containerFs/imageFs usedBytes.

import "encoding/json"

type summaryDoc struct {
	Node struct {
		FS struct {
			UsedBytes *float64 `json:"usedBytes"`
		} `json:"fs"`
		Runtime struct {
			ContainerFS struct {
				UsedBytes *float64 `json:"usedBytes"`
			} `json:"containerFs"`
			ImageFS struct {
				UsedBytes *float64 `json:"usedBytes"`
			} `json:"imageFs"`
		} `json:"runtime"`
	} `json:"node"`
	Pods []struct {
		PodRef struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"podRef"`
		EphemeralStorage struct {
			UsedBytes *float64 `json:"usedBytes"`
		} `json:"ephemeral-storage"`
		Volume []struct {
			Name      string   `json:"name"`
			UsedBytes *float64 `json:"usedBytes"`
		} `json:"volume"`
		Containers []struct {
			Rootfs struct {
				UsedBytes *float64 `json:"usedBytes"`
			} `json:"rootfs"`
			Logs struct {
				UsedBytes *float64 `json:"usedBytes"`
			} `json:"logs"`
			Memory struct {
				UsageBytes *float64 `json:"usageBytes"`
				RSSBytes   *float64 `json:"rssBytes"`
			} `json:"memory"`
		} `json:"containers"`
	} `json:"pods"`
}

// match maps "namespace/name" -> Row.Name (target key).
// emptydirByName/hasEmptydir are keyed by "namespace/name" too.
func parseSummary(raw []byte, node string, now float64,
	match map[string]string, emptydirByName map[string][]string,
	hasEmptydir map[string]bool) ([]*Row, error) {
	var doc summaryDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	othersEph := 0.0
	var rows []*Row
	for _, pod := range doc.Pods {
		eph := pod.EphemeralStorage.UsedBytes
		mkey := pod.PodRef.Namespace + "/" + pod.PodRef.Name
		if rowName, isTarget := match[mkey]; isTarget {
			name := mkey
			var vols []struct {
				Name      string
				UsedBytes *float64
			}
			if hasEmptydir[name] {
				want := map[string]bool{}
				for _, v := range emptydirByName[name] {
					want[v] = true
				}
				for _, v := range pod.Volume {
					if want[v.Name] {
						vols = append(vols, struct {
							Name      string
							UsedBytes *float64
						}{v.Name, v.UsedBytes})
					}
				}
			} else {
				for _, v := range pod.Volume {
					if len(v.Name) < 15 || v.Name[:15] != "kube-api-access" {
						vols = append(vols, struct {
							Name      string
							UsedBytes *float64
						}{v.Name, v.UsedBytes})
					}
				}
			}
			hasVol := len(vols) > 0
			if hasEmptydir[name] {
				hasVol = len(emptydirByName[name]) > 0
			}
			volSum := 0.0
			for _, v := range vols {
				volSum += fval(v.UsedBytes)
			}
			r := &Row{
				Wall: now, Name: rowName, Node: node, HasVol: &hasVol,
				NodeUsed:     doc.Node.FS.UsedBytes,
				NodeContUsed: doc.Node.Runtime.ContainerFS.UsedBytes,
				NodeImgUsed:  doc.Node.Runtime.ImageFS.UsedBytes,
				Eph:          eph, Vol: fptr(volSum),
			}
			for _, c := range pod.Containers {
				r.Rootfs = c.Rootfs.UsedBytes
				r.Logs = c.Logs.UsedBytes
				if c.Memory.UsageBytes != nil && c.Memory.RSSBytes != nil {
					r.Cache = fptr(*c.Memory.UsageBytes - *c.Memory.RSSBytes)
				}
			}
			rows = append(rows, r)
		} else if eph != nil {
			othersEph += *eph
		}
	}
	for _, r := range rows {
		r.OthersEph = fptr(othersEph)
	}
	return rows, nil
}
