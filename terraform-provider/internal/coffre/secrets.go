package coffre

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// Listed is one key of an environment's listing (GET /api/secrets/:project/:environment),
// with only what the provider keeps. A listing gives a plain key's value too: this type
// has no field for it, so it is never decoded.
type Listed struct {
	Key         string  `json:"key"`
	Archived    bool    `json:"archived"`
	Version     *int64  `json:"version"`
	VersionID   *string `json:"versionId"`
	Secret      *string `json:"secret"`
	UpdatedBy   *string `json:"updatedBy"`
	Sensitivity *string `json:"sensitivity"`
	Reference   *struct {
		Source string `json:"source"`
	} `json:"reference"`
	Parent *struct {
		From  string `json:"from"`
		State string `json:"state"`
	} `json:"parent"`
}

// Own says whether the environment holds the key's value itself, live: not
// archived, not passed down by a parent, not a reference.
func (l Listed) Own() bool {
	return !l.Archived && l.Reference == nil && (l.Parent == nil || l.Parent.State == "overridden")
}

// Inherited says whether the key reads what a parent passes down.
func (l Listed) Inherited() bool {
	return !l.Archived && l.Parent != nil && l.Parent.State == "inherited"
}

// Empty says whether the key holds nothing here: archived, dismissed from what a parent passes
// down, or an own row with no value (a reference broken in coffre leaves one). A write that
// replaces nothing makes it again. An inherited key whose version this account cannot see is not
// empty: it holds the parent's value.
func (l Listed) Empty() bool {
	return l.Archived || (l.Parent != nil && l.Parent.State == "removed") || (l.Own() && l.VersionID == nil)
}

func place(project, environment string) string {
	return "/" + url.PathEscape(project) + "/" + url.PathEscape(environment)
}

// Key is one key of an environment, as its listing has it, or nil when the
// environment has no such key. With `fresh`, the environment is listed again.
func (c *Client) Key(ctx context.Context, project, environment, key string, fresh bool) (*Listed, error) {
	keys, err := c.listing(ctx, project, environment, fresh)
	if err != nil {
		return nil, err
	}
	if found, ok := keys[key]; ok {
		return &found, nil
	}
	return nil, nil
}

func (c *Client) listing(ctx context.Context, project, environment string, fresh bool) (map[string]Listed, error) {
	at := place(project, environment)
	return c.listed.get(ctx, at, fresh, func(ctx context.Context) (map[string]Listed, error) {
		var answer struct {
			Keys []Listed `json:"keys"`
		}
		if err := c.call(ctx, http.MethodGet, "/secrets"+at, nil, &answer); err != nil {
			return nil, err
		}
		keys := make(map[string]Listed, len(answer.Keys))
		for _, listed := range answer.Keys {
			keys[listed.Key] = listed
		}
		return keys, nil
	})
}

// Replaces is what a write says the key reads now: a version, by its id, or
// nothing at all (`null`: no value and no reference, here or passed down).
type Replaces struct{ VersionID *string }

// Nothing is the Replaces of a key that holds nothing yet.
var Nothing = Replaces{}

// Version is the Replaces of a key that reads that version now.
func Version(id string) Replaces { return Replaces{VersionID: &id} }

// Written is what a write made of the key: its version, by number, and its sensitivity.
type Written struct {
	Version     int64  `json:"version"`
	Sensitivity string `json:"sensitivity"`
}

// Write gives one key a value, of that sensitivity, only over what it
// `replaces` (PATCH /api/secrets/:project/:environment): coffre refuses it,
// 409 `stale`, when the key reads anything else now.
func (c *Client) Write(ctx context.Context, project, environment, key, value, sensitivity string, replaces Replaces) (Written, error) {
	at := place(project, environment)
	defer c.listed.forget(at)
	written := map[string]any{"value": value, "sensitivity": sensitivity, "replaces": nil}
	if replaces.VersionID != nil {
		written["replaces"] = *replaces.VersionID
	}
	var answer struct {
		Keys map[string]Written `json:"keys"`
	}
	if err := c.call(ctx, http.MethodPatch, "/secrets"+at, map[string]any{key: written}, &answer); err != nil {
		return Written{}, err
	}
	made, ok := answer.Keys[key]
	if !ok || made.Version < 1 {
		return Written{}, fmt.Errorf("coffre's answer to the write named no version of %s", key)
	}
	return made, nil
}

// Archive archives one key (PATCH /api/secrets/:project/:environment/:key): coffre
// keeps its history, and it can be brought back. One that is not there is archived already.
func (c *Client) Archive(ctx context.Context, project, environment, key string) error {
	at := place(project, environment)
	defer c.listed.forget(at)
	err := c.call(ctx, http.MethodPatch, "/secrets"+at+"/"+url.PathEscape(key), map[string]any{"archived": true}, nil)
	if Is(err, http.StatusNotFound, "") {
		return nil
	}
	return err
}
