/**
 * A filled circle with an upward arrow cut out of it. The mask hides the circle where the arrow
 * is, so the arrow shows the background of the pill behind it.
 */
export default function SendIcon() {
  return (
    <svg role="img" aria-label="Send" width="32" height="32" viewBox="0 0 32 32">
      <mask id="ask-send-arrow" maskUnits="userSpaceOnUse" x="0" y="0" width="32" height="32">
        <rect width="32" height="32" fill="white" />
        <path
          d="M16 23V10M10.5 15.5L16 10L21.5 15.5"
          fill="none"
          stroke="black"
          strokeWidth="2.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </mask>
      <circle cx="16" cy="16" r="16" fill="#f2f2f2" mask="url(#ask-send-arrow)" />
    </svg>
  );
}
