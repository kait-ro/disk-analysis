interface ToastProps {
  message: string | null;
}

export function Toast({ message }: ToastProps) {
  if (!message) return null;
  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed right-5 bottom-5 z-50 rounded-md border border-[#d71921] bg-[#141418] px-4 py-2 font-mono text-xs text-white"
    >
      {message}
    </div>
  );
}
