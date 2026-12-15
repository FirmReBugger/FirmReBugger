import { z } from "zod";
import { useState, useEffect, useMemo, useRef } from "react";
import { useApiUrl } from "@/context/api-url-context";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Check, ChevronDown, ChevronRight } from "lucide-react";
import { showSubmittedData } from "@/lib/show-submitted-data";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Form, FormField, FormItem, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";

type ReportDetail = {
  reportPath: string;
  benchmark: string;
  binary: string;
  fuzzer: string;
  run_name: string;
  mtime: number;
};

type TableMutateDrawerProps = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  benchmark: string;
  onSuccess?: (data?: any, query?: TableForm) => void;
  initialValues?: Partial<TableForm>;
  onSelectionsChange?: (values: TableForm) => void;
  ignoreMultiRaven?: boolean;
};

const formSchema = z.object({
  fuzzer: z.array(z.string()).min(1, "Pick at least one fuzzer."),
  selectedReports: z
    .record(z.string(), z.record(z.string(), z.string()))
    .refine(
      (reports) => Object.keys(reports).length > 0,
      "Pick at least one output folder.",
    ),
});
export type TableForm = z.infer<typeof formSchema>;

const chipClass = (on: boolean, disabled = false) =>
  `inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm transition-colors ${
    disabled
      ? "cursor-not-allowed border-dashed text-muted-foreground opacity-50"
      : on
        ? "border-primary bg-primary text-primary-foreground"
        : "border-border bg-background hover:bg-muted"
  }`;

export function TableMutateDrawer({
  open,
  onOpenChange,
  benchmark,
  onSuccess,
  initialValues,
  onSelectionsChange,
  ignoreMultiRaven = false,
}: TableMutateDrawerProps) {
  const API_URL = useApiUrl();
  const [fuzzerOrder, setFuzzerOrder] = useState<string[]>([]);
  const [reportDetails, setReportDetails] = useState<ReportDetail[]>([]);
  const [reportDurations, setReportDurations] = useState<
    Record<string, number | null>
  >({});
  const [loadingReports, setLoadingReports] = useState(false);
  const [selectedFolders, setSelectedFolders] = useState<string[]>([]);
  const [excludedFuzzers, setExcludedFuzzers] = useState<Set<string>>(
    new Set(),
  );
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [binarySearch, setBinarySearch] = useState("");
  const [expandedBinaries, setExpandedBinaries] = useState<Set<string>>(
    new Set(),
  );
  const [submitting, setSubmitting] = useState(false);
  const hydratedRef = useRef(false);

  const form = useForm<TableForm>({
    resolver: zodResolver(formSchema),
    defaultValues: { fuzzer: [], selectedReports: {} },
  });

  const detailsByPath = useMemo(() => {
    const map: Record<string, ReportDetail> = {};
    reportDetails.forEach((d) => {
      map[d.reportPath] = d;
    });
    return map;
  }, [reportDetails]);

  const reportsByBinaryAndFuzzer = useMemo(() => {
    const map: Record<string, Record<string, string[]>> = {};
    reportDetails.forEach((d) => {
      map[d.binary] ??= {};
      map[d.binary][d.fuzzer] ??= [];
      map[d.binary][d.fuzzer].push(d.reportPath);
    });
    return map;
  }, [reportDetails]);

  const folders = useMemo(() => {
    const byFolder = new Map<
      string,
      { binaries: Set<string>; fuzzers: Set<string>; newest: number }
    >();
    reportDetails.forEach((d) => {
      const name = d.run_name || "Unknown output folder";
      const entry = byFolder.get(name) ?? {
        binaries: new Set<string>(),
        fuzzers: new Set<string>(),
        newest: 0,
      };
      entry.binaries.add(d.binary);
      entry.fuzzers.add(d.fuzzer);
      entry.newest = Math.max(entry.newest, d.mtime || 0);
      byFolder.set(name, entry);
    });
    return Array.from(byFolder, ([name, v]) => ({
      name,
      binaries: v.binaries.size,
      fuzzers: v.fuzzers.size,
      newest: v.newest,
    })).sort((a, b) => a.name.localeCompare(b.name));
  }, [reportDetails]);

  const availableFuzzers = useMemo(() => {
    const present = new Set(
      reportDetails
        .filter((d) => selectedFolders.includes(d.run_name))
        .map((d) => d.fuzzer),
    );
    const ordered = fuzzerOrder.filter((f) => present.has(f));
    const extra = Array.from(present)
      .filter((f) => !fuzzerOrder.includes(f))
      .sort((a, b) => a.localeCompare(b));
    return [...ordered, ...extra];
  }, [reportDetails, selectedFolders, fuzzerOrder]);

  const unavailableFuzzers = useMemo(() => {
    const all = Array.from(
      new Set([...fuzzerOrder, ...reportDetails.map((d) => d.fuzzer)]),
    );
    return all.filter((f) => !availableFuzzers.includes(f));
  }, [fuzzerOrder, reportDetails, availableFuzzers]);

  const newestReport = (
    binary: string,
    fuzzer: string,
    inFolders: string[],
  ): string | undefined => {
    const paths = (reportsByBinaryAndFuzzer[binary]?.[fuzzer] || []).filter(
      (p) => inFolders.includes(detailsByPath[p]?.run_name),
    );
    if (paths.length === 0) return undefined;
    return paths.reduce((a, b) =>
      (detailsByPath[b]?.mtime || 0) > (detailsByPath[a]?.mtime || 0) ? b : a,
    );
  };

  const applySelection = (nextFolders: string[], nextExcluded: Set<string>) => {
    const present = new Set(
      reportDetails
        .filter((d) => nextFolders.includes(d.run_name))
        .map((d) => d.fuzzer),
    );
    const fuzzers = [
      ...fuzzerOrder.filter((f) => present.has(f)),
      ...Array.from(present)
        .filter((f) => !fuzzerOrder.includes(f))
        .sort((a, b) => a.localeCompare(b)),
    ].filter((f) => !nextExcluded.has(f));
    const binaries = Array.from(
      new Set(
        reportDetails
          .filter((d) => nextFolders.includes(d.run_name))
          .map((d) => d.binary),
      ),
    ).sort((a, b) => a.localeCompare(b));
    const reports: Record<string, Record<string, string>> = {};
    binaries.forEach((binary) => {
      reports[binary] = {};
      fuzzers.forEach((fuzzer) => {
        const path = newestReport(binary, fuzzer, nextFolders);
        if (path) reports[binary][fuzzer] = path;
      });
    });
    form.clearErrors();
    form.setValue("fuzzer", fuzzers);
    form.setValue("selectedReports", reports);
  };

  useEffect(() => {
    if (!open) return;
    hydratedRef.current = false;
    const load = async () => {
      setLoadingReports(true);
      try {
        const [fuzzersRes, reportsRes] = await Promise.all([
          fetch(`${API_URL}/api/fuzzers/list`),
          fetch(`${API_URL}/api/get_reports`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ benchmark, fuzzers: [] }),
          }),
        ]);
        const fuzzersData = await fuzzersRes.json();
        const reportsData = await reportsRes.json();
        setFuzzerOrder(
          (fuzzersData.items || [])
            .filter((item: { type: string; name: string }) => item.type === "directory")
            .map((item: { name: string }) => item.name),
        );
        setReportDetails(reportsData.report_details || []);
        setReportDurations(reportsData.report_durations || {});
      } catch (error) {
        console.error("Failed to load reports:", error);
        setReportDetails([]);
        setReportDurations({});
      } finally {
        setLoadingReports(false);
      }
    };
    load();
  }, [open, benchmark, API_URL]);

  useEffect(() => {
    if (!open || loadingReports || hydratedRef.current) return;
    if (reportDetails.length === 0) return;
    hydratedRef.current = true;
    const initialReports = initialValues?.selectedReports || {};
    const initialFuzzers = (initialValues?.fuzzer || []).filter(
      (v): v is string => !!v,
    );
    const initialFolders = Array.from(
      new Set(
        Object.values(initialReports)
          .flatMap((byFuzzer) => Object.values(byFuzzer || {}))
          .map((p) => detailsByPath[p as string]?.run_name)
          .filter((n): n is string => !!n),
      ),
    );
    if (initialFolders.length === 0) {
      setSelectedFolders([]);
      setExcludedFuzzers(new Set());
      form.reset({ fuzzer: [], selectedReports: {} });
      return;
    }
    const present = new Set(
      reportDetails
        .filter((d) => initialFolders.includes(d.run_name))
        .map((d) => d.fuzzer),
    );
    const excluded = new Set(
      Array.from(present).filter((f) => !initialFuzzers.includes(f)),
    );
    setSelectedFolders(initialFolders);
    setExcludedFuzzers(excluded);
    form.reset({
      fuzzer: initialFuzzers,
      selectedReports: initialReports as Record<string, Record<string, string>>,
    });
  }, [open, loadingReports, reportDetails]);

  useEffect(() => {
    if (!onSelectionsChange) return;
    const subscription = form.watch((value) => {
      try {
        onSelectionsChange(value as TableForm);
      } catch {
        return;
      }
    });
    return () => subscription.unsubscribe();
  }, [form, onSelectionsChange]);

  const toggleFolder = (name: string) => {
    const next = selectedFolders.includes(name)
      ? selectedFolders.filter((f) => f !== name)
      : [...selectedFolders, name];
    setSelectedFolders(next);
    applySelection(next, excludedFuzzers);
  };

  const toggleFuzzer = (fuzzer: string) => {
    const next = new Set(excludedFuzzers);
    if (next.has(fuzzer)) next.delete(fuzzer);
    else next.add(fuzzer);
    setExcludedFuzzers(next);
    applySelection(selectedFolders, next);
  };

  const setAllFuzzers = (on: boolean) => {
    const next = on ? new Set<string>() : new Set(availableFuzzers);
    setExcludedFuzzers(next);
    applySelection(selectedFolders, next);
  };

  const onSubmit = async (data: TableForm) => {
    const fuzzers = Array.isArray(data.fuzzer) ? data.fuzzer : [data.fuzzer];
    const reportPaths = Object.values(data.selectedReports).flatMap((r) =>
      Object.values(r),
    );
    setSubmitting(true);
    try {
      const response = await fetch(`${API_URL}/api/table/generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          benchmark,
          fuzzers,
          report_paths: reportPaths,
          selected_binaries: Object.keys(data.selectedReports),
          ignore_multi_raven: ignoreMultiRaven,
        }),
      });
      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.error || "Failed to generate table");
      }
      const result = await response.json();
      onSelectionsChange?.(data);
      onSuccess?.(result, data);
      onOpenChange(false);
      showSubmittedData(
        { ...data, benchmark, count: reportPaths.length },
        `Generated table for ${Object.keys(data.selectedReports).length} binaries × ${fuzzers.length} fuzzers - Benchmark: ${benchmark}`,
      );
    } catch (error) {
      form.setError("selectedReports", {
        type: "manual",
        message:
          error instanceof Error ? error.message : "Failed to generate table",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const formatDuration = (seconds: number | null | undefined) => {
    if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds)))
      return null;
    const total = Math.max(0, Number(seconds));
    const h = Math.floor(total / 3600);
    const m = Math.floor((total % 3600) / 60);
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m`;
    return `${Math.floor(total % 60)}s`;
  };

  const selectedReports = form.watch("selectedReports") || {};
  const selectedFuzzers = form.watch("fuzzer") || [];
  const selectedBinaries = Object.keys(selectedReports).sort((a, b) =>
    a.localeCompare(b),
  );
  const reportCount = Object.values(selectedReports).reduce(
    (n, r) => n + Object.keys(r || {}).length,
    0,
  );
  const missingCells =
    selectedBinaries.length * selectedFuzzers.length - reportCount;

  const setReport = (binary: string, fuzzer: string, path: string | null) => {
    const next = { ...selectedReports, [binary]: { ...(selectedReports[binary] || {}) } };
    if (path) next[binary][fuzzer] = path;
    else delete next[binary][fuzzer];
    form.setValue("selectedReports", next);
  };

  return (
    <Sheet
      open={open}
      onOpenChange={(v) => {
        if (!v) {
          setShowAdvanced(false);
          setExpandedBinaries(new Set());
          setBinarySearch("");
        }
        onOpenChange(v);
      }}
    >
      <SheetContent className="flex flex-col">
        <SheetHeader className="text-start">
          <SheetTitle>Generate Table</SheetTitle>
          <SheetDescription>
            Pick the output folders and fuzzers for {benchmark}, then Submit.
            Every binary in those folders is included, using its newest report.
          </SheetDescription>
        </SheetHeader>

        <Form {...form}>
          <form
            id="table-form"
            onSubmit={form.handleSubmit(onSubmit)}
            className="flex-1 space-y-6 overflow-y-auto px-4"
          >
            <section className="space-y-2">
              <div className="text-sm font-medium">Output folders</div>
              {loadingReports ? (
                <p className="text-sm text-muted-foreground">Loading reports…</p>
              ) : folders.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No reports found for {benchmark}.
                </p>
              ) : (
                <div className="max-h-60 overflow-y-auto rounded-md border p-2">
                  <div className="space-y-1">
                    {folders.map((f) => {
                      const on = selectedFolders.includes(f.name);
                      return (
                        <label
                          key={f.name}
                          className={`flex cursor-pointer items-center gap-2 rounded-md border p-2 transition-colors ${
                            on
                              ? "border-primary bg-primary/10"
                              : "border-transparent hover:bg-muted"
                          }`}
                        >
                          <Checkbox
                            checked={on}
                            onCheckedChange={() => toggleFolder(f.name)}
                          />
                          <span className="flex-1 truncate font-mono text-sm">
                            {f.name}
                          </span>
                          <Badge variant="outline" className="shrink-0 text-xs">
                            {f.binaries} binaries
                          </Badge>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}
            </section>

            <FormField
              control={form.control}
              name="fuzzer"
              render={() => (
                <FormItem className="space-y-2">
                  <div className="flex items-center justify-between">
                    <div className="text-sm font-medium">Fuzzers</div>
                    {availableFuzzers.length > 0 && (
                      <div className="flex gap-1">
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 text-xs"
                          onClick={() => setAllFuzzers(true)}
                        >
                          All
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 text-xs"
                          onClick={() => setAllFuzzers(false)}
                        >
                          None
                        </Button>
                      </div>
                    )}
                  </div>
                  <div className="max-h-60 overflow-y-auto rounded-md border p-2">
                    {selectedFolders.length === 0 && (
                      <p className="px-1 pb-2 text-xs text-muted-foreground">
                        Pick an output folder to see which fuzzers have reports.
                      </p>
                    )}
                    <div className="space-y-1">
                      {availableFuzzers.map((fuzzer) => {
                        const on = !excludedFuzzers.has(fuzzer);
                        return (
                          <label
                            key={fuzzer}
                            className={`flex cursor-pointer items-center gap-2 rounded-md border p-2 transition-colors ${
                              on
                                ? "border-primary bg-primary/10"
                                : "border-transparent hover:bg-muted"
                            }`}
                          >
                            <Checkbox
                              checked={on}
                              onCheckedChange={() => toggleFuzzer(fuzzer)}
                            />
                            <span className="flex-1 text-sm font-medium">
                              {fuzzer}
                            </span>
                            {on && <Check className="h-4 w-4 text-primary" />}
                          </label>
                        );
                      })}
                      {unavailableFuzzers.map((fuzzer) => (
                        <div
                          key={fuzzer}
                          className="flex cursor-not-allowed items-center gap-2 rounded-md border border-transparent p-2 opacity-50"
                          title="No reports in the selected output folders"
                        >
                          <Checkbox checked={false} disabled />
                          <span className="flex-1 text-sm text-muted-foreground">
                            {fuzzer}
                          </span>
                          <span className="text-xs text-muted-foreground">
                            no reports
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                  <FormMessage />
                </FormItem>
              )}
            />


            <FormField
              control={form.control}
              name="selectedReports"
              render={() => (
                <FormItem className="space-y-2">
                  <FormMessage />
                  {selectedBinaries.length > 0 && (
                    <div className="rounded-md border">
                      <button
                        type="button"
                        className="flex w-full items-center gap-2 p-2 text-left text-sm"
                        onClick={() => setShowAdvanced((v) => !v)}
                      >
                        {showAdvanced ? (
                          <ChevronDown className="h-4 w-4 text-muted-foreground" />
                        ) : (
                          <ChevronRight className="h-4 w-4 text-muted-foreground" />
                        )}
                        <span className="flex-1 font-medium">
                          Adjust individual reports
                        </span>
                        <span className="text-xs text-muted-foreground">
                          optional
                        </span>
                      </button>
                      {showAdvanced && (
                        <div className="space-y-2 border-t p-2">
                          <Input
                            type="text"
                            placeholder="Search binaries..."
                            value={binarySearch}
                            onChange={(e) => setBinarySearch(e.target.value)}
                          />
                          <div className="max-h-96 space-y-1 overflow-y-auto">
                            {selectedBinaries
                              .filter((b) =>
                                b.toLowerCase().includes(binarySearch.toLowerCase()),
                              )
                              .map((binary) => {
                                const expanded = expandedBinaries.has(binary);
                                const chosen = selectedReports[binary] || {};
                                const count = Object.keys(chosen).length;
                                return (
                                  <div key={binary}>
                                    <button
                                      type="button"
                                      className="flex w-full items-center gap-2 rounded-md p-1.5 text-left hover:bg-muted"
                                      onClick={() =>
                                        setExpandedBinaries((prev) => {
                                          const next = new Set(prev);
                                          if (next.has(binary)) next.delete(binary);
                                          else next.add(binary);
                                          return next;
                                        })
                                      }
                                    >
                                      {expanded ? (
                                        <ChevronDown className="h-4 w-4 text-muted-foreground" />
                                      ) : (
                                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                                      )}
                                      <span className="flex-1 text-sm">{binary}</span>
                                      <Badge variant="outline" className="text-xs">
                                        {count}/{selectedFuzzers.length}
                                      </Badge>
                                    </button>
                                    {expanded && (
                                      <div className="ml-6 space-y-2 py-1">
                                        {selectedFuzzers.map((fuzzer) => {
                                          const options =
                                            reportsByBinaryAndFuzzer[binary]?.[fuzzer] || [];
                                          if (options.length === 0) {
                                            return (
                                              <div
                                                key={fuzzer}
                                                className="text-xs text-muted-foreground"
                                              >
                                                {fuzzer}: no report (N/A)
                                              </div>
                                            );
                                          }
                                          return (
                                            <div key={fuzzer} className="space-y-1">
                                              <div className="text-xs font-medium">
                                                {fuzzer}
                                              </div>
                                              <div className="flex flex-wrap gap-1.5">
                                                {options.map((path) => {
                                                  const on = chosen[fuzzer] === path;
                                                  const d = detailsByPath[path];
                                                  const dur = formatDuration(
                                                    reportDurations[path],
                                                  );
                                                  return (
                                                    <button
                                                      key={path}
                                                      type="button"
                                                      aria-pressed={on}
                                                      className={`${chipClass(on)} text-xs`}
                                                      onClick={() =>
                                                        setReport(binary, fuzzer, on ? null : path)
                                                      }
                                                    >
                                                      <span className="font-mono">
                                                        {d?.run_name || path}
                                                      </span>
                                                      {dur && (
                                                        <span className={on ? "opacity-80" : "text-muted-foreground"}>
                                                          {dur}
                                                        </span>
                                                      )}
                                                    </button>
                                                  );
                                                })}
                                              </div>
                                            </div>
                                          );
                                        })}
                                      </div>
                                    )}
                                  </div>
                                );
                              })}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </FormItem>
              )}
            />
          </form>
        </Form>

        <SheetFooter className="gap-2">
          {selectedBinaries.length > 0 && (
            <p className="text-xs text-muted-foreground">
              {selectedBinaries.length} binaries × {selectedFuzzers.length} fuzzers,{" "}
              {reportCount} reports
              {missingCells > 0 ? `, ${missingCells} N/A` : ""}
            </p>
          )}
          <div className="flex gap-2">
            <SheetClose asChild>
              <Button variant="outline" className="flex-1">
                Cancel
              </Button>
            </SheetClose>
            <Button
              type="submit"
              form="table-form"
              className="flex-1"
              disabled={submitting || selectedBinaries.length === 0}
            >
              {submitting ? "Generating…" : "Submit"}
            </Button>
          </div>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
