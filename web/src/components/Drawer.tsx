import type { ReactNode } from "react";

/** Right drawer: details one click deeper, context never lost. */
export default function Drawer({
  title,
  onClose,
  children,
}: {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <>
      <div className="overlay" onClick={onClose} />
      <aside className="drawer">
        <div className="drawer-head">
          <h2>{title}</h2>
          <button className="drawer-close" onClick={onClose}>
            ✕ esc
          </button>
        </div>
        {children}
      </aside>
    </>
  );
}
