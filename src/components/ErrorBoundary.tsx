import { Component, type ErrorInfo, type ReactNode } from 'react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error?.message || 'Unexpected rendering error occurred.',
    };
  }

  componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Error captured and displayed to user in fallback state
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="mx-auto mt-12 max-w-2xl rounded-lg border border-[#d71921] bg-[#111114] p-6">
          <h2 className="text-[22px] font-semibold text-white">Something went wrong</h2>
          <p className="mt-2 text-[20px] text-[#9393a2]">{this.state.message}</p>
          <button
            type="button"
            onClick={() => this.setState({ hasError: false, message: '' })}
            className="mt-4 rounded-md bg-[#d71921] px-4 py-2 text-[20px] font-semibold text-white hover:bg-[#b8151c]"
          >
            Try again
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
