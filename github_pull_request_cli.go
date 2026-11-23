// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

// maxReportedCheckRunSummary bounds the summary excerpt the reconcile report
// carries for each published run, in runes. A check run's output body may run
// to pages, and this report is a document a person reads to decide what a
// commit is carrying; the excerpt is long enough to show what a run is about
// and short enough that twenty of them still fit on a screen.
const maxReportedCheckRunSummary = 400
