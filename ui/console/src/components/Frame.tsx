import { useLayoutEffect, type ReactNode } from "react";

/** The marking bands, the skip link and the slot for the test-login band
 *  around everything the console shows. */
export function Frame({ marking, children, main = true }: { marking: string | null; children: ReactNode; main?: boolean }) {
  useLayoutEffect(() => {
    const band = document.getElementById("test-band");
    const slot = document.getElementById("test-band-slot");
    if (band && slot && band.parentElement !== slot) slot.appendChild(band);
  }, []);
  return (
    <div className="frame">
      {main ? <a className="skip" href="#main">Skip to main content</a> : null}
      {marking ? (
        <p className="marking"><span className="sr-only">Marking: </span>{marking}</p>
      ) : null}
      <div id="test-band-slot" />
      {children}
      <footer>
        {marking ? <p className="marking"><span className="sr-only">Marking: </span>{marking}</p> : null}
      </footer>
    </div>
  );
}
