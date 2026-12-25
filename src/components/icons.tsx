import { ReactNode } from "react";

function Svg({ children, size = 18 }: { children: ReactNode; size?: number }) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {children}
    </svg>
  );
}

export const IconKey = () => (
  <Svg><circle cx="8" cy="8" r="4" /><path d="M11 11l9 9" /><path d="M16.5 16.5l2-2" /><path d="M19 19l2-2" /></Svg>
);
export const IconAlert = () => (
  <Svg><circle cx="12" cy="12" r="9" /><path d="M12 7.5v5.5" /><path d="M12 16.6h.01" /></Svg>
);
export const IconInfo = () => (
  <Svg><circle cx="12" cy="12" r="9" /><path d="M12 11v5" /><path d="M12 8h.01" /></Svg>
);
export const IconCheck = () => (
  <Svg><path d="M4.5 12.5l5 5 10-11" /></Svg>
);
export const IconCopy = () => (
  <Svg size={14}><rect x="8.5" y="8.5" width="11" height="11" rx="2" /><path d="M15.5 8.5V6.5a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2" /></Svg>
);
export const IconArrowLeft = () => (
  <Svg size={14}><path d="M19 12H6" /><path d="M11 7l-5 5 5 5" /></Svg>
);
export const IconChevron = () => (
  <Svg size={15}><path d="M9 6l6 6-6 6" /></Svg>
);
