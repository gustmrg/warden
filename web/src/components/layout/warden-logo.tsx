export function WardenLogo({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 28 28" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="warden-shield" x1="4" y1="2" x2="24" y2="26" gradientUnits="userSpaceOnUse">
          <stop stopColor="#6366F1" />
          <stop offset="1" stopColor="#3730A3" />
        </linearGradient>
      </defs>
      <path d="M14 2L23.6 5.6V13.1C23.6 19.2 19.5 23.7 14 26C8.5 23.7 4.4 19.2 4.4 13.1V5.6L14 2Z" fill="url(#warden-shield)" />
      <path
        d="M14 9L9.6 14.3M14 9L18.4 14.3M9.6 14.3L14 19L18.4 14.3"
        stroke="white"
        strokeWidth="1.55"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeOpacity="0.92"
      />
      <circle cx="14" cy="9" r="2.1" fill="white" />
      <circle cx="9.6" cy="14.3" r="1.75" fill="white" />
      <circle cx="18.4" cy="14.3" r="1.75" fill="white" />
      <circle cx="14" cy="19.1" r="1.85" fill="#C7D2FE" />
    </svg>
  )
}
