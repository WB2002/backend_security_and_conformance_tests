package container

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/pc/backend-boilerplate-conformance-tests/internal/runner"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/sast"
	"github.com/pc/backend-boilerplate-conformance-tests/internal/types"
)

var (
	bakedSecretKeyRe = regexp.MustCompile(`(?i)(?:^|_)(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|CLIENT_SECRET|SIGNING_?KEY|ENCRYPTION_?KEY|CREDENTIAL|JWT_SECRET|DB_PASS(?:WORD)?)(?:$|_)`)
	bakedSecretValRe = regexp.MustCompile(`(?:^|\b)(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-api03-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{24,}|-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)`)
)

type dockerImageInspect struct {
	ID     string `json:"Id"`
	Config struct {
		User string   `json:"User"`
		Env  []string `json:"Env"`
	} `json:"Config"`
}

type dockerContainerInspect struct {
	ID     string `json:"Id"`
	Name   string `json:"Name"`
	Config struct {
		User string   `json:"User"`
		Env  []string `json:"Env"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool     `json:"Privileged"`
		NetworkMode    string   `json:"NetworkMode"`
		PidMode        string   `json:"PidMode"`
		IpcMode        string   `json:"IpcMode"`
		ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
		Binds          []string `json:"Binds"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

func defaultDockerInspectExec(ctx context.Context, args ...string) ([]byte, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	return cmd.Output()
}

// AuditContainerAndImage runs Trivy image scanning (when imageRef != "") plus pure-Go
// docker image inspect and docker inspect posture checks.
// Baked secret detection inspects ONLY image Config.Env and never flags container runtime -e vars.
func AuditContainerAndImage(
	ctx context.Context,
	imageRef, containerName string,
	mode runner.ExecutionMode,
	execFn runner.CommandExecutor,
	inspectExec func(ctx context.Context, args ...string) ([]byte, error),
) ([]types.SecurityFinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	imageRef = strings.TrimSpace(imageRef)
	containerName = strings.TrimSpace(containerName)

	var findings []types.SecurityFinding

	// 1. Optional Trivy image scan when imageRef is provided.
	if imageRef != "" {
		if execFn != nil || runner.IsToolAvailable(mode, runner.ToolTrivy) {
			trivyFindings, err := sast.RunTrivyImageScan(ctx, imageRef, mode, execFn)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				// Degrade cleanly if optional trivy tool is unavailable.
			} else {
				findings = append(findings, trivyFindings...)
			}
		}
	}

	// Determine docker inspect executor.
	dockerExec := inspectExec
	if dockerExec == nil {
		if _, err := exec.LookPath("docker"); err != nil {
			// Degrade cleanly when docker binary is absent.
			return findings, nil
		}
		dockerExec = defaultDockerInspectExec
	}

	// 2. Inspect image (baked Env secrets + image-level default user).
	var imageUser string
	var hasImageInspect bool
	if imageRef != "" {
		raw, err := dockerExec(ctx, "image", "inspect", imageRef)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		} else if len(strings.TrimSpace(string(raw))) > 0 {
			var imgs []dockerImageInspect
			if err := json.Unmarshal(raw, &imgs); err == nil && len(imgs) > 0 {
				img := imgs[0]
				hasImageInspect = true
				imageUser = strings.TrimSpace(img.Config.User)
				findings = append(findings, auditImageBakedEnvSecrets(imageRef, img.Config.Env)...)
			}
		}
	}

	// 3. Inspect running container posture (never flagging runtime Config.Env).
	if containerName != "" {
		raw, err := dockerExec(ctx, "inspect", containerName)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		} else if len(strings.TrimSpace(string(raw))) > 0 {
			var containers []dockerContainerInspect
			if err := json.Unmarshal(raw, &containers); err == nil && len(containers) > 0 {
				findings = append(findings, auditContainerPosture(containerName, containers[0], imageUser)...)
			}
		}
	} else if hasImageInspect && isRootUser(imageUser) {
		findings = append(findings, types.SecurityFinding{
			ID:          "container-runs-as-root",
			Category:    types.CategoryIaC,
			Tool:        "container-posture",
			Severity:    types.SeverityHigh,
			Title:       "Container image runs as root user",
			Description: fmt.Sprintf("Image %q configures default user %q (root).", imageRef, displayUser(imageUser)),
			Endpoint:    imageRef,
			CWE:         "CWE-250",
		})
	}

	return findings, nil
}

func auditImageBakedEnvSecrets(imageRef string, envVars []string) []types.SecurityFinding {
	var findings []types.SecurityFinding
	for _, entry := range envVars {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if key == "" || val == "" {
			continue
		}
		if bakedSecretKeyRe.MatchString(key) || bakedSecretValRe.MatchString(val) {
			findings = append(findings, types.SecurityFinding{
				ID:          "container-baked-env-secret",
				Category:    types.CategorySupplyChain,
				Tool:        "container-posture",
				Severity:    types.SeverityHigh,
				Title:       fmt.Sprintf("Secret baked into image ENV (%s)", key),
				Description: fmt.Sprintf("Image %q has sensitive environment variable %q baked into Config.Env (value redacted). Inject secrets at runtime instead.", imageRef, key),
				Endpoint:    imageRef,
				CWE:         "CWE-798",
			})
		}
	}
	return findings
}

func auditContainerPosture(containerName string, c dockerContainerInspect, imageUser string) []types.SecurityFinding {
	var findings []types.SecurityFinding

	effectiveUser := strings.TrimSpace(c.Config.User)
	if effectiveUser == "" {
		effectiveUser = imageUser
	}
	if isRootUser(effectiveUser) {
		findings = append(findings, types.SecurityFinding{
			ID:          "container-runs-as-root",
			Category:    types.CategoryIaC,
			Tool:        "container-posture",
			Severity:    types.SeverityHigh,
			Title:       "Container runs as root user",
			Description: fmt.Sprintf("Container %q runs as root (%s).", containerName, displayUser(effectiveUser)),
			Endpoint:    containerName,
			CWE:         "CWE-250",
		})
	}

	if c.HostConfig.Privileged ||
		strings.EqualFold(c.HostConfig.NetworkMode, "host") ||
		strings.EqualFold(c.HostConfig.PidMode, "host") ||
		strings.EqualFold(c.HostConfig.IpcMode, "host") {
		var reasons []string
		if c.HostConfig.Privileged {
			reasons = append(reasons, "Privileged=true")
		}
		if strings.EqualFold(c.HostConfig.NetworkMode, "host") {
			reasons = append(reasons, "NetworkMode=host")
		}
		if strings.EqualFold(c.HostConfig.PidMode, "host") {
			reasons = append(reasons, "PidMode=host")
		}
		if strings.EqualFold(c.HostConfig.IpcMode, "host") {
			reasons = append(reasons, "IpcMode=host")
		}
		findings = append(findings, types.SecurityFinding{
			ID:          "container-privileged-or-hostns",
			Category:    types.CategoryIaC,
			Tool:        "container-posture",
			Severity:    types.SeverityCritical,
			Title:       "Container runs privileged or shares host namespaces",
			Description: fmt.Sprintf("Container %q enables dangerous host isolation settings: %s.", containerName, strings.Join(reasons, ", ")),
			Endpoint:    containerName,
			CWE:         "CWE-250",
		})
	}

	if hasDockerSockMount(c) {
		findings = append(findings, types.SecurityFinding{
			ID:          "container-docker-sock-mount",
			Category:    types.CategoryIaC,
			Tool:        "container-posture",
			Severity:    types.SeverityCritical,
			Title:       "Container mounts host Docker socket",
			Description: fmt.Sprintf("Container %q mounts docker.sock, granting root-equivalent control over the host daemon.", containerName),
			Endpoint:    containerName,
			CWE:         "CWE-250",
		})
	}

	if !c.HostConfig.ReadonlyRootfs {
		findings = append(findings, types.SecurityFinding{
			ID:          "container-writable-rootfs",
			Category:    types.CategoryIaC,
			Tool:        "container-posture",
			Severity:    types.SeverityMedium,
			Title:       "Container root filesystem is writable",
			Description: fmt.Sprintf("Container %q does not set HostConfig.ReadonlyRootfs=true.", containerName),
			Endpoint:    containerName,
			CWE:         "CWE-732",
		})
	}

	return findings
}

func hasDockerSockMount(c dockerContainerInspect) bool {
	for _, bind := range c.HostConfig.Binds {
		if strings.Contains(strings.ToLower(bind), "docker.sock") {
			return true
		}
	}
	for _, m := range c.Mounts {
		if strings.Contains(strings.ToLower(m.Source), "docker.sock") ||
			strings.Contains(strings.ToLower(m.Destination), "docker.sock") {
			return true
		}
	}
	return false
}

func isRootUser(userSpec string) bool {
	u := strings.TrimSpace(strings.ToLower(userSpec))
	if u == "" {
		return true
	}
	userPart := strings.SplitN(u, ":", 2)[0]
	return userPart == "" || userPart == "root" || userPart == "0"
}

func displayUser(u string) string {
	if strings.TrimSpace(u) == "" {
		return "<default/root>"
	}
	return u
}
