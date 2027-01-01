package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Message is one chat message in OpenAI-compatible format.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Usage mirrors DeepSeek's token accounting.
type Usage struct {
	PromptTokens          int `json:"prompt_tokens"`
	CompletionTokens      int `json:"completion_tokens"`
	TotalTokens           int `json:"total_tokens"`
	PromptCacheHitTokens  int `json:"prompt_cache_hit_tokens"`
	PromptCacheMissTokens int `json:"prompt_cache_miss_tokens"`
}

func (u *Usage) Add(o Usage) {
	u.PromptTokens += o.PromptTokens
	u.CompletionTokens += o.CompletionTokens
	u.TotalTokens += o.TotalTokens
	u.PromptCacheHitTokens += o.PromptCacheHitTokens
	u.PromptCacheMissTokens += o.PromptCacheMissTokens
}

// ChatResult is the model reply plus accounting metadata.
type ChatResult struct {
	Content          string
	ReasoningContent string
	FinishReason     string
	Model            string
	Usage            Usage
}

// APIError describes a non-2xx response from the DeepSeek API.
type APIError struct {
	StatusCode int
	Type       string
	Message    string
}

func (e *APIError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("DeepSeek API returned HTTP %d: %s", e.StatusCode, msg)
}

// DeepSeekClient is a minimal OpenAI-compatible chat client with retry logic
// for transient failures. It never logs request headers or the API key.
type DeepSeekClient struct {
	BaseURL     string
	APIKey      string
	Model       string
	Temperature float64
	MaxTokens   int
	HTTPClient  *http.Client
	RetryBase   time.Duration
	MaxRetries  int
	Logf        func(format string, args ...any)
}

func NewDeepSeekClient(c *Config, logf func(string, ...any)) *DeepSeekClient {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &DeepSeekClient{
		BaseURL:     c.APIBase,
		APIKey:      c.APIKey,
		Model:       c.Model,
		Temperature: c.Temperature,
		MaxTokens:   c.MaxTokens,
		HTTPClient:  &http.Client{Timeout: c.Timeout},
		RetryBase:   time.Second,
		MaxRetries:  3,
		Logf:        logf,
	}
}

func (c *DeepSeekClient) endpoint() string {
	base := strings.TrimRight(c.BaseURL, "/")
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	return base + "/chat/completions"
}

func (c *DeepSeekClient) isReasoner() bool {
	m := strings.ToLower(c.Model)
	return strings.Contains(m, "reasoner") || strings.Contains(m, "thinking")
}

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Temperature *float64  `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Stream      bool      `json:"stream"`
}

type chatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Role             string `json:"role"`
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage Usage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

// Chat sends messages and returns the assistant reply. Transient failures
// (network errors, HTTP 429 and 5xx) are retried with exponential backoff.
func (c *DeepSeekClient) Chat(ctx context.Context, msgs []Message) (*ChatResult, error) {
	reqBody := chatRequest{
		Model:    c.Model,
		Messages: msgs,
		Stream:   false,
	}
	if !c.isReasoner() {
		t := c.Temperature
		reqBody.Temperature = &t
		reqBody.MaxTokens = c.MaxTokens
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("encoding request: %w", err)
	}

	retries := c.MaxRetries
	if retries < 1 {
		retries = 1
	}
	base := c.RetryBase
	if base <= 0 {
		base = time.Second
	}

	logf := c.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	var lastErr error
	for attempt := 1; attempt <= retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res, retryAfter, err := c.doOnce(ctx, payload)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !isRetryable(err) || attempt == retries {
			break
		}
		wait := base * time.Duration(1<<(attempt-1))
		if retryAfter > 0 && retryAfter < 30*time.Second {
			wait = retryAfter
		}
		logf("API request failed (%v); retrying in %s (%d/%d)", err, wait, attempt, retries)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil, lastErr
}

type retryableError struct {
	err        error
	retryAfter time.Duration
}

func (e *retryableError) Error() string { return e.err.Error() }
func (e *retryableError) Unwrap() error { return e.err }

func isRetryable(err error) bool {
	var r *retryableError
	return errors.As(err, &r)
}

func (c *DeepSeekClient) doOnce(ctx context.Context, payload []byte) (*ChatResult, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(payload))
	if err != nil {
		return nil, 0, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("User-Agent", "ai-ebpf-agent/"+version)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, &retryableError{err: fmt.Errorf("request failed: %w", err)}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, 0, &retryableError{err: fmt.Errorf("reading response: %w", err)}
	}

	if resp.StatusCode != http.StatusOK {
		apiErr := &APIError{StatusCode: resp.StatusCode, Message: strings.TrimSpace(truncate(string(body), 600))}
		var parsed chatResponse
		if json.Unmarshal(body, &parsed) == nil && parsed.Error != nil {
			apiErr.Type = parsed.Error.Type
			if parsed.Error.Message != "" {
				apiErr.Message = parsed.Error.Message
			}
		}
		apiErr.Message = redactSecret(apiErr.Message, c.APIKey)
		switch {
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			ra := parseRetryAfter(resp.Header.Get("Retry-After"))
			return nil, ra, &retryableError{err: apiErr, retryAfter: ra}
		case resp.StatusCode == http.StatusUnauthorized:
			apiErr.Message = "authentication failed (check DEEPSEEK_API_KEY): " + apiErr.Message
			return nil, 0, apiErr
		case resp.StatusCode == http.StatusPaymentRequired:
			apiErr.Message = "insufficient balance on the DeepSeek account: " + apiErr.Message
			return nil, 0, apiErr
		default:
			return nil, 0, apiErr
		}
	}

	var out chatResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, 0, fmt.Errorf("decoding response: %w (body: %s)", err, truncate(string(body), 200))
	}
	if out.Error != nil {
		return nil, 0, &APIError{StatusCode: resp.StatusCode, Type: out.Error.Type, Message: out.Error.Message}
	}
	if len(out.Choices) == 0 {
		return nil, 0, errors.New("API response contained no choices")
	}
	ch := out.Choices[0]
	model := out.Model
	if model == "" {
		model = c.Model
	}
	return &ChatResult{
		Content:          ch.Message.Content,
		ReasoningContent: ch.Message.ReasoningContent,
		FinishReason:     ch.FinishReason,
		Model:            model,
		Usage:            out.Usage,
	}, 0, nil
}

// redactSecret is a defence-in-depth guard so an API key can never show up in
// error messages or logs, even if a gateway echoes request data back.
func redactSecret(s, secret string) string {
	if secret == "" || len(secret) < 6 {
		return s
	}
	return strings.ReplaceAll(s, secret, "[REDACTED]")
}

func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 0
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}
