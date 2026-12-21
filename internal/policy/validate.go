package policy

import (
	"strings"
)

// validateConfig checks a decoded, resolved compose configuration against the
// deployment policy. It is a rule-for-rule port of the reference validator:
// the rule ids, service names ("-" for stack level), violation order and
// value semantics must stay identical.
func validateConfig(cfg any, repoRoot string) []Violation {
	violations := []Violation{}
	add := func(service, rule string, value any) {
		violations = append(violations, Violation{Service: service, Rule: rule, Value: value})
	}

	root := objectOf(cfg)
	services := objectOf(root.get("services"))
	if services == nil {
		add("-", "invalid_config", "services")
		return violations
	}
	if services.length() > maxServices {
		add("-", "too_many_services", services.length())
	}

	configs := objectOf(root.get("configs"))
	secrets := objectOf(root.get("secrets"))
	topConfigs := map[string]bool{}
	for _, key := range configs.keysInOrder() {
		topConfigs[key] = true
	}
	topSecrets := map[string]bool{}
	for _, key := range secrets.keysInOrder() {
		topSecrets[key] = true
	}

	totalReplicas := int64(0)
	totalMem := 0.0
	totalCpus := 0.0

	for _, name := range services.keysInOrder() {
		service := objectOf(services.get(name))
		if service == nil {
			add(name, "invalid_service", nil)
			continue
		}

		// Flatly forbidden keys.
		if truthy(service.get("privileged")) {
			add(name, "privileged", true)
		}
		for _, key := range []string{
			"network_mode", "cap_add", "security_opt", "sysctls", "extra_hosts", "links",
			"devices", "device_cgroup_rules", "volumes_from", "ports",
			"dns", "dns_search", "dns_opt", "logging", "gpus",
		} {
			if truthy(service.get(key)) {
				add(name, key, service.get(key))
			}
		}
		for _, key := range []string{"pid", "ipc", "uts", "userns_mode", "cgroup"} {
			if strings.ToLower(pyString(service.get(key))) == "host" {
				add(name, key+"_host", service.get(key))
			}
		}
		if truthy(service.get("oom_kill_disable")) {
			add(name, "oom_kill_disable", true)
		}
		for _, key := range []string{"oom_score_adj", "mem_swappiness"} {
			if service.has(key) {
				add(name, key, service.get(key))
			}
		}
		if truthy(service.get("ulimits")) {
			for _, item := range iterableItems(service.get("ulimits")) {
				limitName, isString := item.(string)
				if !isString || limitName != "nofile" {
					add(name, "ulimits", item)
				}
			}
		}
		if size, ok := parseSize(service.get("shm_size")); ok && size > float64(maxShm) {
			add(name, "shm_size", service.get("shm_size"))
		}
		if grace, ok := parseDuration(service.get("stop_grace_period")); ok && grace > maxGraceSeconds {
			add(name, "stop_grace_period", service.get("stop_grace_period"))
		}

		// Platform labels.
		for _, pair := range asPairs(service.get("labels")) {
			key := pair[0]
			if strings.HasPrefix(key, "aiploy.") || strings.HasPrefix(key, "com.docker.compose.") {
				add(name, "platform_label", key)
			}
		}

		// Image origin.
		if isLocalImage(service.get("image")) {
			add(name, "local_image", service.get("image"))
		}

		// Build.
		if build := objectOf(service.get("build")); build != nil {
			if strings.ToLower(pyString(build.get("network"))) == "host" {
				add(name, "build_network_host", build.get("network"))
			}
			if truthy(build.get("extra_hosts")) {
				add(name, "build_extra_hosts", build.get("extra_hosts"))
			}
			context := any(".")
			if build.has("context") {
				context = build.get("context")
			}
			if !withinRepo(context, repoRoot) {
				add(name, "build_context_outside_repo", context)
			}
		}

		// Files that end up inside the container.
		for _, entry := range asList(service.get("env_file")) {
			pathValue := any(entry)
			if entryObj := objectOf(entry); entryObj != nil {
				pathValue = entryObj.get("path")
			}
			if !withinRepo(pathValue, repoRoot) {
				add(name, "env_file_outside_repo", pathValue)
			}
		}
		for _, entry := range asList(service.get("configs")) {
			source := any(entry)
			if entryObj := objectOf(entry); entryObj != nil {
				source = entryObj.get("source")
			}
			if ref, ok := source.(string); ok && !topConfigs[ref] && !withinRepo(ref, repoRoot) {
				add(name, "config_outside_repo", ref)
			}
		}
		for _, entry := range asList(service.get("secrets")) {
			source := any(entry)
			if entryObj := objectOf(entry); entryObj != nil {
				source = entryObj.get("source")
			}
			if ref, ok := source.(string); ok && !topSecrets[ref] && !withinRepo(ref, repoRoot) {
				add(name, "secret_outside_repo", ref)
			}
		}

		// Volumes (after resolution always in long syntax).
		if truthy(service.get("volumes")) {
			for _, volume := range iterableItems(service.get("volumes")) {
				vol := objectOf(volume)
				if vol == nil {
					add(name, "invalid_volume", volume)
					continue
				}
				kind := vol.get("type")
				sourceRaw := vol.get("source")
				source := sourceRaw
				if !truthy(source) {
					source = ""
				}
				isNpipe := false
				if text, ok := source.(string); ok {
					isNpipe = strings.HasPrefix(text, "//") || strings.Contains(text, `\\.\pipe\`)
				}
				switch {
				case kind == "npipe" || isNpipe:
					add(name, "npipe_volume", source)
				case kind == "bind":
					if !withinRepo(sourceRaw, repoRoot) {
						add(name, "bind_mount_outside_repo", sourceRaw)
					}
				case kind == "volume":
					if truthy(vol.get("external")) {
						add(name, "external_volume", sourceRaw)
					}
					if truthy(vol.get("driver_opts")) {
						add(name, "volume_driver_opts", vol.get("driver_opts"))
					}
				case kind != "tmpfs":
					add(name, "unknown_volume_type", kind)
				}
			}
		}

		// Static addresses.
		if networks := objectOf(service.get("networks")); networks != nil {
			for _, networkName := range networks.keysInOrder() {
				networkCfg := objectOf(networks.get(networkName))
				if networkCfg != nil &&
					(truthy(networkCfg.get("ipv4_address")) || truthy(networkCfg.get("ipv6_address"))) {
					add(name, "static_ip", networkName)
				}
			}
		}

		// Deploy.
		replicas := int64(1)
		mem := float64(defaultMem)
		cpus := defaultCpus
		if deploy := objectOf(service.get("deploy")); deploy != nil {
			replicaValue := any(int64(1))
			if deploy.has("replicas") {
				replicaValue = deploy.get("replicas")
			}
			if !truthy(replicaValue) {
				replicaValue = int64(1)
			}
			if parsed, ok := pyInt(replicaValue); ok {
				replicas = parsed
			}
			if replicas > maxReplicasService {
				add(name, "too_many_replicas", replicas)
			}
			if truthy(deploy.get("placement")) {
				add(name, "deploy_placement", deploy.get("placement"))
			}
			if strings.ToLower(pyString(deploy.get("mode"))) == "global" {
				add(name, "deploy_mode_global", deploy.get("mode"))
			}
			resources := objectOf(deploy.get("resources"))
			limits := objectOf(resources.get("limits"))
			if size, ok := parseSize(limits.get("memory")); ok && size != 0 {
				mem = size
			}
			if parsed, ok := parseCpus(limits.get("cpus")); ok && parsed != 0 {
				cpus = parsed
			}
		}
		if mem > float64(maxMemService) {
			mem = float64(maxMemService)
		}
		if cpus > maxCpusService {
			cpus = maxCpusService
		}
		totalReplicas += replicas
		totalMem += mem * float64(replicas)
		totalCpus += cpus * float64(replicas)
	}

	// Top level: networks, volumes, configs, secrets.
	if networks := objectOf(root.get("networks")); networks != nil {
		for _, networkName := range networks.keysInOrder() {
			networkCfg := objectOf(networks.get(networkName))
			if networkCfg == nil {
				continue
			}
			if truthy(networkCfg.get("external")) {
				add("-", "external_network", networkName)
			}
			if truthy(networkCfg.get("driver_opts")) {
				add("-", "network_driver_opts", networkName)
			}
			if truthy(networkCfg.get("ipam")) {
				add("-", "network_ipam", networkName)
			}
		}
	}
	if volumes := objectOf(root.get("volumes")); volumes != nil {
		for _, volumeName := range volumes.keysInOrder() {
			volumeCfg := objectOf(volumes.get(volumeName))
			if volumeCfg == nil {
				continue
			}
			if truthy(volumeCfg.get("external")) {
				add("-", "external_volume", volumeName)
			}
			if truthy(volumeCfg.get("driver_opts")) {
				add("-", "volume_driver_opts", volumeName)
			}
		}
	}
	for _, section := range []struct {
		field string
		rule  string
		known map[string]bool
	}{
		{"configs", "config_outside_repo", topConfigs},
		{"secrets", "secret_outside_repo", topSecrets},
	} {
		if entries := objectOf(root.get(section.field)); entries != nil {
			for _, entryName := range entries.keysInOrder() {
				entry := objectOf(entries.get(entryName))
				if entry == nil {
					continue
				}
				if file, ok := entry.get("file").(string); ok && file != "" && !withinRepo(file, repoRoot) {
					add("-", section.rule, file)
				}
			}
		}
	}

	if totalReplicas > maxReplicasStack {
		add("-", "too_many_replicas_total", totalReplicas)
	}
	if totalMem > float64(maxMemStack) {
		add("-", "stack_memory_exceeded", int64(totalMem))
	}
	if totalCpus > maxCpusStack {
		add("-", "stack_cpu_exceeded", pyRound2(totalCpus))
	}
	return violations
}
