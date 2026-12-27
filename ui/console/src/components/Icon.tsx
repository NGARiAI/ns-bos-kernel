// Icons drawn on a 16 px grid with a 1.5 px stroke. Beside a word they are
// hidden from assistive technology.

export type IconName =
  | "pass" | "fail" | "unverified" | "na" | "paused" | "stale" | "chevron" | "copy" | "user" | "caret" | "refresh" | "clock" | "close";

export function Icon({ name }: { name: IconName }) {
  const common = { className: "ic", viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", strokeWidth: 1.5, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true, focusable: false };
  switch (name) {
    case "pass":
      return (<svg {...common}><circle cx="8" cy="8" r="6.25" fill="currentColor" /><path d="M5 8.2l2.1 2.1L11 6" stroke="var(--on-icon, var(--pass-tint))" /></svg>);
    case "fail":
      return (<svg {...common}><rect x="1.75" y="1.75" width="12.5" height="12.5" rx="1.5" fill="currentColor" /><path d="M5.5 5.5l5 5M10.5 5.5l-5 5" stroke="var(--fail-tint)" /></svg>);
    case "unverified":
      return (<svg {...common}><path d="M8 2l6.2 11H1.8z" /><path d="M6.6 7a1.5 1.5 0 112.2 1.3c-.5.3-.8.6-.8 1.2M8 11.4v.1" /></svg>);
    case "na":
      return (<svg {...common}><circle cx="8" cy="8" r="6.25" strokeDasharray="2.2 2" /><path d="M5.5 8h5" /></svg>);
    case "paused":
      return (<svg {...common}><rect x="1.75" y="1.75" width="12.5" height="12.5" rx="1.5" /><path d="M6 5.5v5M10 5.5v5" /></svg>);
    case "stale":
      return (<svg {...common}><circle cx="8" cy="8" r="6.25" strokeDasharray="2.2 2" /><path d="M5 8.2l2.1 2.1L11 6" /></svg>);
    case "chevron":
      return (<svg {...common}><path d="M4 6l4 4 4-4" /></svg>);
    case "caret":
      return (<svg {...common}><path d="M6 4l4 4-4 4" /></svg>);
    case "copy":
      return (<svg {...common}><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" /><path d="M10.5 5.5v-2a1 1 0 00-1-1h-6a1 1 0 00-1 1v6a1 1 0 001 1h2" /></svg>);
    case "user":
      return (<svg {...common}><circle cx="8" cy="5.5" r="2.5" /><path d="M3 13.5c.6-2.4 2.5-3.5 5-3.5s4.4 1.1 5 3.5" /></svg>);
    case "clock":
      return (<svg {...common}><circle cx="8" cy="8" r="6.25" /><path d="M8 4.5V8l2.3 1.4" /></svg>);
    case "close":
      return (<svg {...common}><path d="M4 4l8 8M12 4l-8 8" /></svg>);
    case "refresh":
      return (<svg {...common}><path d="M13 8a5 5 0 11-1.6-3.7M13 2.5v2.8h-2.8" /></svg>);
  }
}
