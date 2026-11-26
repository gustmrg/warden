package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"warden/api/internal/sources"
)

var (
	discordAllowedHosts = map[string]struct{}{
		"discord.com":        {},
		"discordapp.com":     {},
		"canary.discord.com": {},
		"ptb.discord.com":    {},
	}
	discordWebhookPathRe = regexp.MustCompile(`^/api(?:/v\d+)?/webhooks/(\d+)/([\w-]+)/?$`)
)

const (
	discordMaxLines       = 15
	discordMaxDescription = 4096
	discordMaxRetryAfter  = 10.0
	discordRequestTimeout = 10 * time.Second
)

const (
	colorKEV      = 0x7f1d1d
	colorCritical = 0xdc2626
	colorHigh     = 0xea580c
	colorMedium   = 0xca8a04
	colorLow      = 0x2563eb
	colorUnknown  = 0x6b7280
)

type DiscordEmbedFooter struct {
	Text string `json:"text"`
}

type DiscordEmbed struct {
	Title       string              `json:"title"`
	URL         string              `json:"url,omitempty"`
	Description string              `json:"description"`
	Color       int                 `json:"color"`
	Footer      *DiscordEmbedFooter `json:"footer,omitempty"`
}

type DiscordAllowedMentions struct {
	Parse []string `json:"parse"`
}

type DiscordPayload struct {
	Username        string                 `json:"username"`
	Content         string                 `json:"content,omitempty"`
	Embeds          []DiscordEmbed         `json:"embeds,omitempty"`
	AllowedMentions DiscordAllowedMentions `json:"allowed_mentions"`
}

type DiscordProvider struct {
	HTTPClient *http.Client
}

func NewDiscordProvider(httpClient *http.Client) *DiscordProvider {
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	// Desativa redirects (equivalente a redirect: 'error' no fetch)
	clientCopy := *httpClient
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("redirects não permitidos")
	}
	return &DiscordProvider{HTTPClient: &clientCopy}
}

func (p *DiscordProvider) ParseTarget(raw string) (*ParsedTarget, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, false
	}
	if parsed.Scheme != "https" || parsed.Port() != "" {
		return nil, false
	}
	if _, ok := discordAllowedHosts[parsed.Hostname()]; !ok {
		return nil, false
	}
	matches := discordWebhookPathRe.FindStringSubmatch(parsed.Path)
	if len(matches) != 3 {
		return nil, false
	}
	webhookID, token := matches[1], matches[2]
	suffix := token
	if len(suffix) > 4 {
		suffix = suffix[len(suffix)-4:]
	}
	return &ParsedTarget{
		URL:  fmt.Sprintf("https://discord.com/api/webhooks/%s/%s", webhookID, token),
		Hint: fmt.Sprintf("webhook %s · token ••••%s", webhookID, suffix),
	}, true
}

func findingLine(f AlertFinding) string {
	tag := strings.ToUpper(string(f.Severity))
	if f.InKEV {
		tag = "KEV"
	}
	id := f.CanonicalID
	if f.URL != nil && *f.URL != "" {
		id = fmt.Sprintf("[%s](%s)", f.CanonicalID, *f.URL)
	}
	fix := "(sem correção listada)"
	if f.FixedVersion != nil && *f.FixedVersion != "" {
		fix = fmt.Sprintf("→ `%s`", *f.FixedVersion)
	}
	dev := ""
	if f.IsDev {
		dev = " · dev"
	}
	return fmt.Sprintf("**[%s]** %s em `%s@%s` %s%s", tag, id, f.PackageName, f.Version, fix, dev)
}

func colorForFindings(findings []AlertFinding) int {
	for _, f := range findings {
		if f.InKEV {
			return colorKEV
		}
	}
	order := []struct {
		sev   sources.Severity
		color int
	}{
		{sources.SeverityCritical, colorCritical},
		{sources.SeverityHigh, colorHigh},
		{sources.SeverityMedium, colorMedium},
		{sources.SeverityLow, colorLow},
	}
	for _, entry := range order {
		for _, f := range findings {
			if f.Severity == entry.sev {
				return entry.color
			}
		}
	}
	return colorUnknown
}

func ToDiscordPayload(message AlertMessage) DiscordPayload {
	payload := DiscordPayload{
		Username:        "Warden",
		AllowedMentions: DiscordAllowedMentions{Parse: []string{}},
	}

	switch message.Kind {
	case "test":
		payload.Content = fmt.Sprintf("✅ Canal **%s** conectado ao Warden.", message.ChannelName)
		return payload

	case "onboarding":
		var c SeverityCounts
		if message.Counts != nil {
			c = *message.Counts
		}
		color := colorUnknown
		if c.KEV > 0 {
			color = colorKEV
		} else if c.Critical > 0 {
			color = colorCritical
		}
		lines := []string{
			"Achados detectados no primeiro scan, incluindo dependências de desenvolvimento:",
			fmt.Sprintf("**%d** críticas · **%d** altas · **%d** médias · **%d** baixas", c.Critical, c.High, c.Medium, c.Low),
		}
		if c.KEV > 0 {
			lines = append(lines, fmt.Sprintf("⚠️ **%d** já exploradas ativamente (CISA KEV)", c.KEV))
		}
		embed := DiscordEmbed{
			Title:       message.Project.Name,
			Description: strings.Join(lines, "\n"),
			Color:       color,
		}
		if message.Project.URL != nil {
			embed.URL = *message.Project.URL
		}
		payload.Embeds = []DiscordEmbed{embed}
		return payload

	case "new_findings":
		limit := min(len(message.Findings), discordMaxLines)
		shown := make([]string, 0, limit)
		length := 0
		for _, f := range message.Findings[:limit] {
			line := findingLine(f)
			if len(shown) == 0 && utf8.RuneCountInString(line) > discordMaxDescription {
				tag := strings.ToUpper(string(f.Severity))
				if f.InKEV {
					tag = "KEV"
				}
				line = fmt.Sprintf("**[%s]** %s", tag, f.CanonicalID)
				if utf8.RuneCountInString(line) > discordMaxDescription {
					runes := []rune(line)
					line = string(runes[:discordMaxDescription-1]) + "…"
				}
			}
			added := utf8.RuneCountInString(line)
			if len(shown) > 0 {
				added++
			}
			if length+added > discordMaxDescription {
				break
			}
			shown = append(shown, line)
			length += added
		}
		hidden := len(message.Findings) - len(shown)
		embed := DiscordEmbed{
			Title:       fmt.Sprintf("Novos alertas em %s", message.Project.Name),
			Description: strings.Join(shown, "\n"),
			Color:       colorForFindings(message.Findings),
		}
		if message.Project.URL != nil {
			embed.URL = *message.Project.URL
		}
		if hidden > 0 {
			embed.Footer = &DiscordEmbedFooter{Text: fmt.Sprintf("+%d outros no painel", hidden)}
		}
		payload.Embeds = []DiscordEmbed{embed}
		return payload

	case "new_secrets":
		const rotateHint = "Rotacione as credenciais: apagar o commit não basta."
		shown := make([]string, 0, min(len(message.Secrets), discordMaxLines)+1)
		length := utf8.RuneCountInString(rotateHint)
		color := colorHigh
		for _, sec := range message.Secrets {
			if sec.Verified != nil && *sec.Verified {
				color = colorCritical
			}
			if len(shown) == discordMaxLines {
				continue
			}
			line := secretLine(sec)
			added := utf8.RuneCountInString(line) + 1
			if length+added > discordMaxDescription {
				continue
			}
			shown = append(shown, line)
			length += added
		}
		hidden := len(message.Secrets) - len(shown)
		embed := DiscordEmbed{
			Title:       fmt.Sprintf("Segredos expostos em %s", message.Project.Name),
			Description: strings.Join(append(shown, rotateHint), "\n"),
			Color:       color,
		}
		if message.Project.URL != nil {
			embed.URL = *message.Project.URL
		}
		if hidden > 0 {
			embed.Footer = &DiscordEmbedFooter{Text: fmt.Sprintf("+%d outros no painel", hidden)}
		}
		payload.Embeds = []DiscordEmbed{embed}
		return payload
	}

	return payload
}

const discordMaxSecretPath = 120

func secretLine(s AlertSecret) string {
	tag := "NÃO VERIFICADO"
	if s.Verified != nil {
		tag = "INATIVO"
		if *s.Verified {
			tag = "ATIVO"
		}
	}
	// Keep the end of long paths: the file name is the useful part.
	location := s.File
	if runes := []rune(location); len(runes) > discordMaxSecretPath {
		location = "…" + string(runes[len(runes)-discordMaxSecretPath+1:])
	}
	if s.Line > 0 {
		location = fmt.Sprintf("%s:%d", location, s.Line)
	}
	return fmt.Sprintf("**[%s]** `%s` em `%s`", tag, s.RuleID, location)
}

func (p *DiscordProvider) Send(ctx context.Context, targetURL string, message AlertMessage) error {
	return p.post(ctx, targetURL, ToDiscordPayload(message), false)
}

func (p *DiscordProvider) post(ctx context.Context, targetURL string, payload DiscordPayload, retried bool) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, discordRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter := 1.0
		var parsed struct {
			RetryAfter *float64 `json:"retry_after"`
		}
		if json.Unmarshal(body, &parsed) == nil && parsed.RetryAfter != nil {
			retryAfter = *parsed.RetryAfter
		} else if h := resp.Header.Get("Retry-After"); h != "" {
			if v, err := strconv.ParseFloat(h, 64); err == nil {
				retryAfter = v
			}
		}
		if math.IsNaN(retryAfter) || math.IsInf(retryAfter, 0) || retryAfter < 0 {
			retryAfter = 1.0
		}
		if !retried && retryAfter <= discordMaxRetryAfter {
			timer := time.NewTimer(time.Duration(retryAfter * float64(time.Second)))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			return p.post(ctx, targetURL, payload, true)
		}
		return &DeliveryError{
			Message:           "Discord respondeu 429",
			Retryable:         true,
			RetryAfterSeconds: retryAfter,
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := string(body)
		if len(detail) > 200 {
			detail = detail[:200]
		}
		msg := fmt.Sprintf("Discord respondeu %d", resp.StatusCode)
		if detail != "" {
			msg += ": " + detail
		}
		return &DeliveryError{
			Message:   msg,
			Retryable: resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode >= 500,
		}
	}
	return nil
}

func (p *DiscordProvider) VerifyTarget(ctx context.Context, targetURL string) error {
	reqCtx, cancel := context.WithTimeout(ctx, discordRequestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return errors.New("Não foi possível contatar o Discord para validar o webhook")
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return errors.New("Não foi possível contatar o Discord para validar o webhook")
	}
	resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound {
		return errors.New("Webhook não encontrado no Discord (foi excluído ou a URL está incompleta)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Discord respondeu %d ao validar o webhook", resp.StatusCode)
	}
	return nil
}
