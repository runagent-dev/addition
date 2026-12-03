import { useEffect, useRef, useState } from "react";
import { getGuide, getGuideTopic, type Guide } from "./api";
import { Markdown } from "./Markdown";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function GuidePage() {
  const [guide, setGuide] = useState<Guide>();
  const [topic, setTopic] = useState<string | null>(null);
  const [text, setText] = useState<string>();
  const [error, setError] = useState<string>();
  const wanted = useRef<string | null>(null);

  useEffect(() => {
    getGuide().then(setGuide, (e) => setError(message(e)));
  }, []);

  const read = async (id: string | null) => {
    wanted.current = id;
    setTopic(id);
    setText(undefined);
    setError(undefined);
    if (id === null) return;
    try {
      const answer = await getGuideTopic(id);
      if (wanted.current === id) setText(answer.body);
    } catch (e) {
      if (wanted.current === id) setError(message(e));
    }
  };

  const shown = topic === null ? guide?.index : text;
  return (
    <section className="card guide">
      <h2>Guide</h2>
      <nav className="topics">
        <button type="button" aria-current={topic === null ? "page" : undefined} onClick={() => void read(null)}>
          Index
        </button>
        {guide?.topics.map((t) => (
          <button
            key={t.id}
            type="button"
            data-topic={t.id}
            title={t.summary}
            aria-current={topic === t.id ? "page" : undefined}
            onClick={() => void read(t.id)}
          >
            {t.id}
          </button>
        ))}
      </nav>
      {error && <p className="banner banner-fail">{error}</p>}
      {shown === undefined ? (
        !error && <p className="muted">Loading…</p>
      ) : (
        <div className="guide-text">
          <Markdown source={shown} />
        </div>
      )}
    </section>
  );
}
