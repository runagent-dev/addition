package service

import (
	"fmt"
	"strings"

	"github.com/runagent-dev/addition/internal/guide"
)

// GuideIndex is the guide's overview and its list of topics, as Markdown.
func (s *Service) GuideIndex() (string, error) {
	g, err := s.loadGuide()
	if err != nil {
		return "", err
	}
	return g.Index(s.d.Version), nil
}

// GuideTopics lists the guide's topics.
func (s *Service) GuideTopics() ([]guide.Entry, error) {
	g, err := s.loadGuide()
	if err != nil {
		return nil, err
	}
	return g.Entries(), nil
}

// GuideTopic is one topic as Markdown, or every topic for "all".
func (s *Service) GuideTopic(id string) (string, error) {
	g, err := s.loadGuide()
	if err != nil {
		return "", err
	}
	if id == "all" {
		return g.All(), nil
	}
	topic, ok := g.Topic(id)
	if !ok {
		return "", unknownTopic(g)
	}
	return topic.Body, nil
}

func (s *Service) loadGuide() (*guide.Guide, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	g, err := guide.Load(s.d.GuideFS, c)
	if err != nil {
		return nil, &Error{Code: "guide", Message: err.Error(), Exit: ExitInternal}
	}
	return g, nil
}

func unknownTopic(g *guide.Guide) *Error {
	var ids []string
	for _, e := range g.Entries() {
		ids = append(ids, e.ID)
	}
	return &Error{Code: "unknown-topic", Exit: ExitUsage,
		Message: fmt.Sprintf("unknown guide topic; valid topics: %s", strings.Join(ids, ", "))}
}
