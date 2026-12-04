import { useEffect, useState } from "react";
import { TriangleAlert } from "lucide-react";
import { useApiUrl } from "@/context/api-url-context";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";

type Check = {
  name: string;
  ok: boolean;
  message: string;
  fix: string | null;
};

type SystemStatus = {
  engineRunning: boolean;
  diskFreePercent: number;
  inodesFreePercent: number;
  problems: Check[];
};

export function EngineStatus() {
  const API_URL = useApiUrl();
  const [status, setStatus] = useState<SystemStatus | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const response = await fetch(`${API_URL}/api/system/status`);
        if (response.ok && !cancelled) setStatus(await response.json());
      } catch (error) {
        console.error("Failed to fetch system status:", error);
      }
    };
    load();
    const interval = setInterval(load, 10000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [API_URL]);

  if (!status || (status.engineRunning && status.problems.length === 0)) {
    return null;
  }

  return (
    <Alert variant="destructive">
      <TriangleAlert className="h-4 w-4" />
      <AlertTitle>
        {status.engineRunning
          ? "Runs are paused until these are fixed"
          : "Engine not running"}
      </AlertTitle>
      <AlertDescription>
        {!status.engineRunning && (
          <p>
            Queued jobs will not start. Start it with{" "}
            <code className="rounded bg-muted px-1">uv run frb engine</code> (or
            run <code className="rounded bg-muted px-1">uv run frb app</code>).
          </p>
        )}
        {status.problems.length > 0 && (
          <ul className="mt-1 list-disc space-y-1 pl-4">
            {status.problems.map((check) => (
              <li key={check.name}>
                <span>{check.message}</span>
                {check.fix && (
                  <code className="mt-0.5 block w-fit select-all rounded bg-muted px-1 text-xs">
                    {check.fix}
                  </code>
                )}
              </li>
            ))}
          </ul>
        )}
        <span className="mt-1 block text-xs">
          Disk free {status.diskFreePercent}% · Inodes free{" "}
          {status.inodesFreePercent}%
        </span>
      </AlertDescription>
    </Alert>
  );
}
