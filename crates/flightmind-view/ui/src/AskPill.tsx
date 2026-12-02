import { useEffect, useRef, useState } from "react";
import { ApiError, messageOf, type Api, type AskReply } from "./api";
import { isAskShortcut } from "./keys";
import SendIcon from "./SendIcon";

/** The aircraft a question is about. Only the fields the pill reads. */
interface Selected {
  icao24: string;
  callsign: string | null;
}

interface Props {
  /** True while the pointer is over the map. Ctrl+Space opens the pill only then. */
  active: boolean;
  selected: Selected | null;
  api: Api;
  onOpenRecord: (rawRef: string) => void;
}

/** What the answer card shows: lines of text with citation chips, or one error message. */
type Shown = { kind: "answer"; lines: string[]; citations: string[] } | { kind: "error"; message: string };

const MAX_QUESTION_CHARS = 500;
const RATE_LIMITED_TEXT = "Too many questions; wait a minute";

/** The question pill at the bottom of the map. It is closed, and hidden, until Ctrl+Space opens it. */
export function AskPill({ active, selected, api, onOpenRecord }: Props) {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [pending, setPending] = useState(false);
  const [shown, setShown] = useState<Shown | null>(null);
  const [focusRequest, setFocusRequest] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  // Counts the sends, and each close. An answer is shown only if its send is still the latest.
  const sendCount = useRef(0);

  useEffect(() => {
    if (open) inputRef.current?.focus();
  }, [open, focusRequest]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape" && open) {
        close();
        return;
      }
      if (active && isAskShortcut(event)) {
        event.preventDefault();
        setOpen(true);
        setFocusRequest((count) => count + 1);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [active, open]);

  function close() {
    // Any answer still in flight now belongs to a closed pill, so it is dropped.
    sendCount.current += 1;
    setOpen(false);
    setPending(false);
    setShown(null);
  }

  async function send() {
    const question = text.trim();
    if (question === "" || pending) return;
    sendCount.current += 1;
    const id = sendCount.current;
    setPending(true);
    setShown(null);
    try {
      const reply = await api.ask(question, selected ? selected.icao24 : null);
      if (id === sendCount.current) setShown(toShown(reply));
    } catch (error: unknown) {
      if (id === sendCount.current) setShown(errorShown(error));
    } finally {
      if (id === sendCount.current) setPending(false);
    }
  }

  const placeholder = selected
    ? `Ask about ${selected.callsign?.trim() || selected.icao24}`
    : "Ask about this recording";
  const sendDisabled = text.trim() === "" || pending;

  return (
    <div className="ask" hidden={!open}>
      {shown?.kind === "answer" && (
        <div className="ask-card" aria-live="polite">
          {shown.lines.map((line, index) => (
            <p key={index}>{line}</p>
          ))}
          {shown.citations.length > 0 && (
            <div className="ask-chips">
              {shown.citations.map((rawRef) => (
                <button key={rawRef} type="button" className="ask-chip" onClick={() => onOpenRecord(rawRef)}>
                  {rawRef}
                </button>
              ))}
            </div>
          )}
        </div>
      )}
      {shown?.kind === "error" && (
        <div className="ask-card ask-card-error" role="alert">
          {shown.message}
        </div>
      )}
      <form
        className="ask-bar"
        onSubmit={(event) => {
          event.preventDefault();
          void send();
        }}
      >
        <input
          ref={inputRef}
          className="ask-input"
          type="text"
          aria-label="Question"
          autoComplete="off"
          maxLength={MAX_QUESTION_CHARS}
          placeholder={placeholder}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
        <button type="submit" className="ask-send" disabled={sendDisabled}>
          <SendIcon />
        </button>
      </form>
    </div>
  );
}

/** Maps a server reply to what the card shows. */
function toShown(reply: AskReply): Shown {
  if (reply.status === "error") {
    return { kind: "error", message: reply.error ?? "The question could not be answered." };
  }
  return {
    kind: "answer",
    lines: reply.answer_md.split("\n"),
    citations: reply.status === "ok" ? reply.citations : [],
  };
}

/** Maps a failed request to what the card shows. A 429 gets its own wording. */
function errorShown(error: unknown): Shown {
  if (error instanceof ApiError && error.status === 429) {
    return { kind: "error", message: RATE_LIMITED_TEXT };
  }
  return { kind: "error", message: messageOf(error) };
}
