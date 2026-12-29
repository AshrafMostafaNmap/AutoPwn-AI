import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("Unhandled UI error:", error, info.componentStack);
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="page col" style={{ gap: 12, maxWidth: 520, margin: "48px auto" }} role="alert">
          <h1 className="ttl">Something went wrong</h1>
          <p className="s13 t3">An unexpected error occurred while rendering this view.</p>
          <button className="btn p" onClick={() => window.location.reload()}>Reload page</button>
        </div>
      );
    }
    return this.props.children;
  }
}

export function RouteErrorFallback() {
  return (
    <div className="page col" style={{ gap: 12, maxWidth: 520, margin: "48px auto" }} role="alert">
      <h1 className="ttl">Unable to load page</h1>
      <p className="s13 t3">Please reload the page to try again.</p>
      <button className="btn p" onClick={() => window.location.reload()}>Reload page</button>
    </div>
  );
}
