import { Switch, Route, Router as WouterRouter } from "wouter";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Toaster } from "@/components/ui/toaster";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ThemeProvider } from "@/components/ui/theme-provider";
import NotFound from "@/pages/not-found";
import Dashboard from "@/pages/dashboard";
import ScanDetail from "@/pages/scan-detail";
import Vulnerabilities from "@/pages/vulnerabilities";
import Reports from "@/pages/reports";
import History from "@/pages/history";
import Assets from "@/pages/assets";
import Fixes from "@/pages/fixes";
import Settings from "@/pages/settings";
import Login from "@/pages/login";
import { NewScanProvider } from "@/hooks/use-new-scan";
import NewScanDialog from "@/components/new-scan-dialog";
import { setAuthToken } from "@workspace/api-client-react";
import { supabase } from "@/lib/supabase";
import { useEffect, useState } from "react";
import type { Session } from "@supabase/supabase-js";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function Router() {
  return (
    <Switch>
      <Route path="/" component={Dashboard} />
      <Route path="/scans/:id" component={ScanDetail} />
      <Route path="/vulnerabilities" component={Vulnerabilities} />
      <Route path="/reports" component={Reports} />
      <Route path="/history" component={History} />
      <Route path="/assets" component={Assets} />
      <Route path="/fixes" component={Fixes} />
      <Route path="/settings" component={Settings} />
      <Route component={NotFound} />
    </Switch>
  );
}


function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    supabase.auth.getSession().then(({ data: { session } }) => {
      setSession(session);
      setAuthToken(session?.access_token || null);
      setLoading(false);
    });

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      setSession(session);
      setAuthToken(session?.access_token || null);
    });

    return () => subscription.unsubscribe();
  }, []);

  if (loading) {
    return <div className="h-screen w-screen bg-background" />;
  }

  if (!session) {
    return <Login />;
  }

  return (
    <ThemeProvider defaultTheme="light" storageKey="armorguard-theme">
      <QueryClientProvider client={queryClient}>
        <TooltipProvider>
          <WouterRouter base={import.meta.env.BASE_URL.replace(/\/$/, "")}>
            <NewScanProvider>
              <Router />
              <NewScanDialog />
            </NewScanProvider>
          </WouterRouter>
          <Toaster />
        </TooltipProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

export default App;
