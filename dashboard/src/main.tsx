import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./styles/index.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider } from "react-router-dom";

import { AuthProvider } from "./app/AuthProvider";
import { ErrorBoundary } from "./app/ErrorBoundary";
import { LabEventsProvider } from "./app/LabEventsProvider";
import { LabProvider } from "./app/LabProvider";
import { router } from "./app/routes";
import { ThemeProvider } from "./app/ThemeProvider";
import { ToastProvider } from "./shared/ui/Toast";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider>
      <ToastProvider>
        <ErrorBoundary>
          <AuthProvider>
            <LabProvider>
              <LabEventsProvider>
                <RouterProvider router={router} />
              </LabEventsProvider>
            </LabProvider>
          </AuthProvider>
        </ErrorBoundary>
      </ToastProvider>
    </ThemeProvider>
  </StrictMode>,
);
