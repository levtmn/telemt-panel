/* Charts of the statistics screens (uPlot). No inline code, no string evaluation, no innerHTML:
   CSP is script-src 'self' and every label is inserted with textContent.

   MARKUP (see templates/user_stats/_chart.html)

     <div class="stats-chart">
       <div class="stats-plot" data-chart="line|bars|stack" data-url="/path.json?x=1"
            data-height="260" data-empty="Нет данных за период" role="group" aria-label="..."></div>
       <details class="stats-details" data-chart-details>
         <summary>Таблица значений</summary>
         <div class="stats-table-wrap"></div>
       </details>
     </div>

   data-chart   line   a line (stepped when the unit is "count": a count holds until it changes)
                bars   one bar per x
                stack  bars stacked by series (the JSON holds the real values; they are summed here)
   data-url     GET endpoint (same origin, session cookie) that returns the JSON below
   data-height  plot height in px (default 260)
   data-empty   text of the empty state

   PERIOD SWITCH   <button type="button" data-chart-switch="#plot-id" data-chart-url="/x.json?n=7">
                   points the chart at another URL (the previous drawing stays, dimmed, meanwhile).

   JSON CONTRACT (GET data-url)

     {"x": [epoch seconds, ascending],
      "series": [{"label": "Text", "values": [number | null, ...], "role": "main|partial|limit",
                  "slot": 1}],
      "unit": "bytes" | "count",
      "partial": [epoch seconds]}

   x and every values array have the same length; null is a gap (no data), never zero. "role" is
   optional ("main"); "partial" series are lower-bound overlays, "limit" a threshold line. "slot"
   (1..8, optional) picks the palette colour, so a series keeps its colour when others disappear;
   without it the position decides. "partial" marks x values whose data is incomplete (a poll
   failed): they get a marker on the axis and a note in the table. An empty "x" is the empty state.

   Colours come from the CSS variables --chart-1..8, --chart-grid, --chart-axis, --chart-ink,
   --chart-surface, --chart-warn (stats.css; light, dark and prefers-color-scheme) and are read
   again when <html data-bs-theme> changes. Time labels are Moscow time.

   LIFECYCLE   charts start on DOMContentLoaded and after every htmx swap, are resized with a
   ResizeObserver, and are destroyed when htmx removes their element (or when they are found
   detached). The text alternative (table) is built from the same JSON in the sibling <details>,
   unless that element already holds a server-rendered <table data-static>. */
(function () {
  "use strict";

  var TZ = "Europe/Moscow";
  var NBSP = " ";
  var BYTE_UNITS = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  var MAX_TABLE_ROWS = 400;
  var DEFAULT_HEIGHT = 260;
  var MESSAGES = {
    loading: "Загрузка графика…",
    empty: "Нет данных за выбранный период.",
    error: "Не удалось загрузить график.",
    session: "Сессия истекла: обновите страницу и войдите заново.",
    retry: "Повторить",
    total: "Всего",
    time: "Время (МСК)",
    day: "День",
    partialNote: "неполные данные",
    partialLegend: "день с неполным опросом",
    tableCut: "Показаны первые строки; полные данные есть в графике.",
    noUplot: "Библиотека графиков не загружена."
  };

  var states = new Set();
  var registry = new WeakMap();

  /* ---------- formatting ---------- */

  function groupThousands(n) {
    return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, NBSP);
  }

  function formatBytes(value) {
    var n = Math.abs(Math.round(value));
    var sign = value < 0 ? "-" : "";
    if (n < 1024) {
      return sign + n + NBSP + BYTE_UNITS[0];
    }
    var index = 1;
    var unit = 1024;
    while (index < BYTE_UNITS.length - 1 && n >= unit * 1024) {
      index += 1;
      unit *= 1024;
    }
    var tenths = Math.floor((n * 10 + unit / 2) / unit);
    if (tenths >= 10240 && index < BYTE_UNITS.length - 1) {
      index += 1;
      unit *= 1024;
      tenths = Math.floor((n * 10 + unit / 2) / unit);
    }
    var whole = Math.floor(tenths / 10);
    var frac = tenths % 10;
    return sign + groupThousands(whole) + (frac ? "," + frac : "") + NBSP + BYTE_UNITS[index];
  }

  function formatValue(unit, value) {
    if (value === null || value === undefined) {
      return "—";
    }
    return unit === "bytes" ? formatBytes(value) : groupThousands(Math.round(value));
  }

  var dateFormat = null;
  function mskParts(epoch) {
    if (!dateFormat) {
      dateFormat = new Intl.DateTimeFormat("ru-RU", {
        timeZone: TZ, day: "2-digit", month: "2-digit", year: "numeric",
        hour: "2-digit", minute: "2-digit", hourCycle: "h23"
      });
    }
    var out = {};
    dateFormat.formatToParts(new Date(epoch * 1000)).forEach(function (p) {
      out[p.type] = p.value;
    });
    return out;
  }

  function formatMoment(epoch, dayOnly) {
    var p = mskParts(epoch);
    var day = p.day + "." + p.month + "." + p.year;
    return dayOnly ? day : day + " " + p.hour + ":" + p.minute;
  }

  function isDaily(data) {
    return data.x.length > 1 && data.x[1] - data.x[0] >= 86400;
  }

  /* ---------- colours (CSS variables, read at build time) ---------- */

  function readTheme(el) {
    var cs = window.getComputedStyle(el);
    function get(name, fallback) {
      var v = cs.getPropertyValue(name).trim();
      return v || fallback;
    }
    var slots = [];
    for (var i = 1; i <= 8; i += 1) {
      slots.push(get("--chart-" + i, "#2a78d6"));
    }
    return {
      slots: slots,
      grid: get("--chart-grid", "#e1e0d9"),
      axis: get("--chart-axis", "#6b6a66"),
      ink: get("--chart-ink", "#1f2328"),
      surface: get("--chart-surface", "#ffffff"),
      warn: get("--chart-warn", "#b45309")
    };
  }

  function withAlpha(color, alpha) {
    var m = /^#([0-9a-f]{6})$/i.exec(color);
    if (!m) {
      return color;
    }
    var n = parseInt(m[1], 16);
    return "rgba(" + (n >> 16) + "," + ((n >> 8) & 255) + "," + (n & 255) + "," + alpha + ")";
  }

  /* ---------- DOM helpers (textContent only) ---------- */

  function make(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function siblingDetails(el) {
    var node = el.nextElementSibling;
    while (node) {
      if (node.matches("details[data-chart-details]")) {
        return node;
      }
      node = node.nextElementSibling;
    }
    return null;
  }

  function slotOf(series, index) {
    var s = series.slot;
    return typeof s === "number" && s >= 1 && s <= 8 ? s : (index % 8) + 1;
  }

  /* ---------- data validation ---------- */

  function numberOrNull(v) {
    return typeof v === "number" && isFinite(v) ? v : null;
  }

  function normalise(raw) {
    if (!raw || !Array.isArray(raw.x) || !Array.isArray(raw.series)) {
      return null;
    }
    var x = raw.x.map(Number);
    if (x.some(function (v) { return !isFinite(v); })) {
      return null;
    }
    var series = [];
    raw.series.forEach(function (s, index) {
      if (!s || !Array.isArray(s.values) || s.values.length !== x.length) {
        return;
      }
      series.push({
        label: String(s.label === undefined ? "" : s.label),
        values: s.values.map(numberOrNull),
        role: s.role === "partial" || s.role === "limit" ? s.role : "main",
        slot: slotOf(s, index)
      });
    });
    var partial = Array.isArray(raw.partial) ? raw.partial.map(Number).filter(isFinite) : [];
    return {
      x: x,
      series: series,
      unit: raw.unit === "bytes" ? "bytes" : "count",
      partial: partial
    };
  }

  function hasValues(data) {
    return data.x.length > 0 && data.series.some(function (s) {
      return s.role === "main" && s.values.some(function (v) { return v !== null; });
    });
  }

  /* ---------- state box (loading / empty / error) ---------- */

  function showState(state, kind, text, withRetry) {
    var box = state.box;
    clear(box);
    box.className = "stats-state stats-state-" + kind;
    box.appendChild(make("span", "", text));
    if (withRetry) {
      var btn = make("button", "btn btn-sm stats-btn-quiet stats-retry", MESSAGES.retry);
      btn.type = "button";
      btn.addEventListener("click", function () { load(state); });
      box.appendChild(btn);
    }
    box.hidden = false;
    state.el.classList.toggle("is-empty", kind !== "loading");
  }

  function hideState(state) {
    state.box.hidden = true;
    state.el.classList.remove("is-empty");
  }

  /* ---------- text alternative ---------- */

  function buildTable(state) {
    var holder = state.details && state.details.querySelector(".stats-table-wrap");
    if (!holder || holder.querySelector("table[data-static]")) {
      return;
    }
    clear(holder);
    var data = state.data;
    if (!data || !hasValues(data)) {
      holder.appendChild(make("p", "text-body-secondary mb-0", state.emptyText));
      return;
    }
    var main = data.series.filter(function (s) { return s.role !== "limit"; });
    var daily = isDaily(data);
    var stacked = state.kind === "stack" && main.length > 1;
    var table = make("table", "table table-sm stats-table");
    table.appendChild(make("caption", "visually-hidden", state.label));
    var head = make("tr");
    [daily ? MESSAGES.day : MESSAGES.time].concat(main.map(function (s) { return s.label; }))
      .forEach(function (text) {
        var th = make("th", "", text);
        th.scope = "col";
        head.appendChild(th);
      });
    if (stacked) {
      var totalHead = make("th", "", MESSAGES.total);
      totalHead.scope = "col";
      head.appendChild(totalHead);
    }
    table.appendChild(make("thead")).appendChild(head);
    var body = table.appendChild(make("tbody"));
    var partialSet = {};
    data.partial.forEach(function (x) { partialSet[x] = true; });
    var rows = 0;
    var previous = null;
    var cut = false;
    for (var i = 0; i < data.x.length; i += 1) {
      var cells = main.map(function (s) { return s.values[i]; });
      var key = cells.join("|");
      if (state.kind === "line" && key === previous) {
        continue; // a step line: only the moments the value changes
      }
      previous = key;
      if (rows >= MAX_TABLE_ROWS) {
        cut = true;
        break;
      }
      rows += 1;
      var tr = make("tr");
      var when = make("th", "", formatMoment(data.x[i], daily));
      when.scope = "row";
      if (partialSet[data.x[i]]) {
        when.appendChild(make("span", "stats-note", " (" + MESSAGES.partialNote + ")"));
      }
      tr.appendChild(when);
      var total = 0;
      var any = false;
      cells.forEach(function (v) {
        tr.appendChild(make("td", "text-end", formatValue(data.unit, v)));
        if (v !== null) {
          total += v;
          any = true;
        }
      });
      if (stacked) {
        tr.appendChild(make("td", "text-end fw-semibold", any ? formatValue(data.unit, total) : "—"));
      }
      body.appendChild(tr);
    }
    holder.appendChild(table);
    if (cut) {
      holder.appendChild(make("p", "small text-body-secondary mb-0", MESSAGES.tableCut));
    }
  }

  /* ---------- legend and tooltip ---------- */

  function keyClasses(s, kind) {
    return "stats-key stats-slot-" + s.slot +
      (s.role === "limit" ? " stats-key-limit" : "") +
      (kind === "line" || s.role === "limit" ? " stats-key-line" : " stats-key-box") +
      (s.role !== "main" ? " stats-key-dashed" : "");
  }

  function buildLegend(state) {
    var legend = state.legend;
    clear(legend);
    var items = state.data.series;
    var wantPartial = state.data.partial.length > 0;
    if (items.length < 2 && !wantPartial) {
      legend.hidden = true;
      return;
    }
    items.forEach(function (s) {
      var item = make("span", "stats-legend-item");
      var key = make("span", keyClasses(s, state.kind));
      key.setAttribute("aria-hidden", "true");
      item.appendChild(key);
      item.appendChild(make("span", "", s.label));
      legend.appendChild(item);
    });
    if (wantPartial) {
      var note = make("span", "stats-legend-item");
      var dot = make("span", "stats-key stats-key-dot");
      dot.setAttribute("aria-hidden", "true");
      note.appendChild(dot);
      note.appendChild(make("span", "", MESSAGES.partialLegend));
      legend.appendChild(note);
    }
    legend.hidden = false;
  }

  function showTooltip(state, u) {
    var tip = state.tip;
    var idx = u.cursor.idx;
    if (idx === null || idx === undefined || u.cursor.left < 0) {
      tip.hidden = true;
      return;
    }
    var data = state.data;
    clear(tip);
    var head = formatMoment(data.x[idx], isDaily(data));
    if (data.partial.indexOf(data.x[idx]) !== -1) {
      head += " · " + MESSAGES.partialNote;
    }
    tip.appendChild(make("div", "stats-tip-head", head));
    var total = 0;
    var any = false;
    data.series.forEach(function (s) {
      var v = s.values[idx];
      var row = make("div", "stats-tip-row");
      row.appendChild(make("span", keyClasses(s, "line").replace(" stats-key-box", "")));
      row.appendChild(make("strong", "stats-tip-value", formatValue(data.unit, v)));
      row.appendChild(make("span", "stats-tip-label", s.label));
      tip.appendChild(row);
      if (s.role === "main" && v !== null) {
        total += v;
        any = true;
      }
    });
    if (state.kind === "stack" && data.series.length > 1 && any) {
      var row = make("div", "stats-tip-row stats-tip-total");
      row.appendChild(make("strong", "stats-tip-value", formatValue(data.unit, total)));
      row.appendChild(make("span", "stats-tip-label", MESSAGES.total));
      tip.appendChild(row);
    }
    tip.hidden = false;
    var width = tip.offsetWidth;
    var left = u.cursor.left + u.over.offsetLeft + 14;
    if (left + width > state.el.clientWidth) {
      left = Math.max(0, u.cursor.left + u.over.offsetLeft - width - 14);
    }
    tip.style.left = left + "px";
    tip.style.top = Math.max(0, u.cursor.top + u.over.offsetTop - 8) + "px";
  }

  /* ---------- the chart ---------- */

  function stackedColumns(data) {
    // cumulative sums bottom -> top; a gap where no series has a value
    var main = data.series.filter(function (s) { return s.role === "main"; });
    var sums = new Array(data.x.length).fill(0);
    var seen = new Array(data.x.length).fill(false);
    var columns = main.map(function (s) {
      return s.values.map(function (v, i) {
        if (v !== null) {
          sums[i] += v;
          seen[i] = true;
        }
        return sums[i];
      });
    });
    return columns.map(function (col) {
      return col.map(function (v, i) { return seen[i] ? v : null; });
    });
  }

  /* x labels in Moscow time: HH:MM inside a couple of days, dd.mm for days (mm.yyyy for years) */
  function timeAxisValues(daily) {
    return function (u, splits) {
      var span = (u.scales.x.max || 0) - (u.scales.x.min || 0);
      return splits.map(function (epoch) {
        var p = mskParts(epoch);
        if (daily || (span > 2 * 86400 && p.hour === "00" && p.minute === "00")) {
          return span > 150 * 86400 ? p.month + "." + p.year : p.day + "." + p.month;
        }
        return p.hour + ":" + p.minute;
      });
    };
  }

  /* Round steps in the units the labels use (powers of 1024): ticks at 10 ГБ, 20 ГБ, not 18,6 ГБ. */
  function byteSteps() {
    var steps = [];
    for (var power = 0; power <= 5; power += 1) {
      [1, 2, 5, 10, 20, 50, 100, 256, 512].forEach(function (m) {
        steps.push(m * Math.pow(1024, power));
      });
    }
    return steps;
  }

  function buildChart(state) {
    var UPlot = window.uPlot;
    var data = state.data;
    var theme = readTheme(state.el);
    var kind = state.kind;
    var unit = data.unit;
    var stack = kind === "stack";
    var bars = kind === "bars" || stack;
    var columns;
    var plotSeries;
    if (stack) {
      var cumulative = stackedColumns(data);
      var mains = data.series.filter(function (s) { return s.role === "main"; });
      // draw the tallest (top) cumulative first so the lower layers overpaint it
      var order = mains.map(function (s, i) { return i; }).reverse();
      columns = order.map(function (i) { return cumulative[i]; });
      plotSeries = order.map(function (i) { return mains[i]; });
    } else {
      columns = data.series.map(function (s) { return s.values; });
      plotSeries = data.series;
    }
    // the 2 px surface-coloured gap between bars only fits wide bars: a year of days leaves about
    // 3 px per bar, and a gap would eat the whole bar
    var slotPx = (Math.max(220, state.el.clientWidth || 320) - 90) / Math.max(1, data.x.length);
    var uSeries = [{}];
    plotSeries.forEach(function (s) {
      var color = s.role === "limit" ? theme.ink : theme.slots[s.slot - 1];
      var spec = { label: s.label, spanGaps: false, points: { show: false } };
      if (bars) {
        spec.stroke = theme.surface;
        spec.fill = color;
        spec.width = slotPx >= 8 ? 2 : 0;
        spec.paths = UPlot.paths.bars({ size: [0.8, 24], gap: 0 });
      } else {
        spec.stroke = color;
        spec.width = s.role === "limit" ? 1.5 : 2;
        if (s.role === "main") {
          spec.fill = withAlpha(color, 0.1);
        } else {
          spec.dash = [6, 4];
        }
        if (unit === "count") {
          spec.paths = UPlot.paths.stepped({ align: 1 });
        }
      }
      uSeries.push(spec);
    });
    var axisFont = "12px system-ui, -apple-system, 'Segoe UI', sans-serif";
    var opts = {
      width: Math.max(220, state.el.clientWidth || 320),
      height: state.height,
      tzDate: function (ts) { return UPlot.tzDate(new Date(ts * 1000), TZ); },
      legend: { show: false },
      padding: [12, data.x[data.x.length - 1] - data.x[0] > 150 * 86400 ? 32 : 8, 0, 0],
      cursor: { y: false, points: { show: false }, drag: { x: false, y: false }, x: true },
      scales: {
        x: { time: true },
        y: {
          range: function (u, min, max) {
            var top = unit === "count" ? Math.max(2, Math.ceil(max) + 1) : (max || 1) * 1.08;
            return [0, top];
          }
        }
      },
      axes: [
        {
          stroke: theme.axis, grid: { stroke: theme.grid, width: 1 },
          ticks: { stroke: theme.grid, width: 1 }, font: axisFont,
          values: timeAxisValues(isDaily(data))
        },
        {
          stroke: theme.axis, grid: { stroke: theme.grid, width: 1 },
          ticks: { show: false }, font: axisFont, size: unit === "bytes" ? 76 : 44,
          incrs: unit === "count" ? [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000] : byteSteps(),
          values: function (u, splits) {
            return splits.map(function (v) { return formatValue(unit, v); });
          }
        }
      ],
      series: uSeries,
      hooks: {
        setCursor: [function (u) { showTooltip(state, u); }],
        draw: [function (u) {
          if (!data.partial.length) {
            return;
          }
          var ctx = u.ctx;
          var ratio = window.devicePixelRatio || 1;
          var bottom = u.bbox.top + u.bbox.height;
          ctx.save();
          ctx.fillStyle = theme.warn;
          ctx.strokeStyle = theme.surface;
          ctx.lineWidth = 2 * ratio;
          data.partial.forEach(function (x) {
            var px = u.valToPos(x, "x", true);
            if (px < u.bbox.left || px > u.bbox.left + u.bbox.width) {
              return;
            }
            ctx.beginPath();
            ctx.arc(px, bottom - 6 * ratio, 4 * ratio, 0, 2 * Math.PI);
            ctx.stroke();
            ctx.fill();
          });
          ctx.restore();
        }]
      }
    };
    state.chart = new UPlot(opts, [data.x].concat(columns), state.plotHost);
    state.theme = theme;
  }

  function destroyChart(state) {
    if (state.chart) {
      state.chart.destroy();
      state.chart = null;
    }
    if (state.tip) {
      state.tip.hidden = true;
    }
  }

  function render(state, data) {
    state.data = data;
    destroyChart(state);
    state.label = state.el.getAttribute("aria-label") || "";
    if (!hasValues(data)) {
      state.legend.hidden = true;
      showState(state, "empty", state.emptyText, false);
      buildTable(state);
      return;
    }
    hideState(state);
    buildLegend(state);
    if (!window.uPlot) {
      showState(state, "error", MESSAGES.noUplot, false);
    } else {
      buildChart(state);
    }
    buildTable(state);
  }

  /* ---------- loading ---------- */

  function load(state) {
    if (state.abort) {
      state.abort.abort();
    }
    var controller = typeof AbortController === "function" ? new AbortController() : null;
    state.abort = controller;
    var url = state.el.getAttribute("data-url");
    if (!url) {
      showState(state, "error", MESSAGES.error, false);
      return;
    }
    state.el.classList.add("is-loading");
    if (!state.chart) {
      showState(state, "loading", MESSAGES.loading, false);
    }
    var options = { credentials: "same-origin", headers: { Accept: "application/json" } };
    if (controller) {
      options.signal = controller.signal;
    }
    window.fetch(url, options).then(function (response) {
      var type = response.headers.get("content-type") || "";
      if (response.redirected || response.status === 401 || response.status === 403) {
        throw new Error("session");
      }
      if (!response.ok || type.indexOf("application/json") === -1) {
        throw new Error("http");
      }
      return response.json();
    }).then(function (json) {
      if (!registry.has(state.el)) {
        return;
      }
      var data = normalise(json);
      if (!data) {
        throw new Error("shape");
      }
      state.el.classList.remove("is-loading");
      render(state, data);
    }).catch(function (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      if (!registry.has(state.el)) {
        return;
      }
      state.el.classList.remove("is-loading");
      destroyChart(state);
      var expired = err && err.message === "session";
      showState(state, "error", expired ? MESSAGES.session : MESSAGES.error, !expired);
    });
  }

  /* ---------- lifecycle ---------- */

  function resize(state) {
    if (!state.el.isConnected) {
      destroy(state);
      return;
    }
    var width = state.el.clientWidth;
    if (state.chart && width > 0 && Math.abs(width - state.lastWidth) > 1) {
      state.lastWidth = width;
      state.chart.setSize({ width: Math.max(220, width), height: state.height });
    }
  }

  function setup(el) {
    if (registry.has(el)) {
      return;
    }
    var kind = el.getAttribute("data-chart");
    if (kind !== "line" && kind !== "bars" && kind !== "stack") {
      return;
    }
    clear(el);
    el.classList.add("stats-plot-ready");
    var plotHost = make("div", "stats-plot-host");
    var box = make("div", "stats-state");
    var legend = make("div", "stats-legend");
    legend.hidden = true;
    var tip = make("div", "stats-tip");
    tip.hidden = true;
    tip.setAttribute("aria-hidden", "true");
    el.appendChild(plotHost);
    el.appendChild(box);
    el.appendChild(legend);
    el.appendChild(tip);
    var height = parseInt(el.getAttribute("data-height") || "", 10);
    var state = {
      el: el, kind: kind, plotHost: plotHost, box: box, legend: legend, tip: tip,
      height: height > 80 && height < 900 ? height : DEFAULT_HEIGHT,
      emptyText: el.getAttribute("data-empty") || MESSAGES.empty,
      details: siblingDetails(el), chart: null, data: null, abort: null,
      lastWidth: el.clientWidth, observer: null, theme: null, label: ""
    };
    registry.set(el, state);
    states.add(state);
    if (typeof ResizeObserver === "function") {
      state.observer = new ResizeObserver(function () { resize(state); });
      state.observer.observe(el);
    }
    load(state);
  }

  function destroy(state) {
    if (state.abort) {
      state.abort.abort();
    }
    if (state.observer) {
      state.observer.disconnect();
      state.observer = null;
    }
    destroyChart(state);
    states.delete(state);
    registry.delete(state.el);
  }

  function init(root) {
    var scope = root && root.querySelectorAll ? root : document;
    var found = Array.prototype.slice.call(scope.querySelectorAll("[data-chart]"));
    if (scope.matches && scope.matches("[data-chart]")) {
      found.push(scope);
    }
    found.forEach(setup);
  }

  function sweep() {
    states.forEach(function (state) {
      if (!state.el.isConnected) {
        destroy(state);
      }
    });
  }

  /* ---------- events ---------- */

  document.addEventListener("click", function (event) {
    var origin = event.target;
    if (!(origin instanceof Element)) {
      return;
    }
    var button = origin.closest("[data-chart-switch]");
    if (!button) {
      return;
    }
    var target = document.querySelector(button.getAttribute("data-chart-switch"));
    var url = button.getAttribute("data-chart-url");
    var state = target ? registry.get(target) : null;
    if (!state || !url) {
      return;
    }
    event.preventDefault();
    var group = button.closest("[data-chart-switch-group]") || button.parentElement;
    if (group) {
      Array.prototype.forEach.call(group.querySelectorAll("[data-chart-switch]"), function (b) {
        b.setAttribute("aria-pressed", b === button ? "true" : "false");
        b.classList.toggle("active", b === button);
      });
    }
    target.setAttribute("data-url", url);
    load(state);
  });

  function onTheme() {
    states.forEach(function (state) {
      if (state.chart && state.data) {
        destroyChart(state);
        buildChart(state);
      }
    });
  }

  document.addEventListener("htmx:afterSwap", function () {
    sweep();
    init(document);
  });
  document.addEventListener("htmx:beforeCleanupElement", function (event) {
    var el = event.target;
    if (el instanceof Element && registry.has(el)) {
      destroy(registry.get(el));
    }
  });
  document.addEventListener("htmx:responseError", function (event) {
    var el = event.target;
    if (el instanceof Element && el.hasAttribute("data-lazy-section")) {
      el.textContent = "Не удалось загрузить раздел. Обновите страницу, чтобы повторить.";
    }
  });
  document.addEventListener("htmx:sendError", function (event) {
    var el = event.target;
    if (el instanceof Element && el.hasAttribute("data-lazy-section")) {
      el.textContent = "Нет связи с панелью: раздел не загружен. Обновите страницу.";
    }
  });

  if (typeof MutationObserver === "function") {
    new MutationObserver(onTheme).observe(document.documentElement, {
      attributes: true, attributeFilter: ["data-bs-theme"]
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { init(document); });
  } else {
    init(document);
  }

  window.mtpanelCharts = { init: init, formatBytes: formatBytes };
})();
