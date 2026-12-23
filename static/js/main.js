(function () {
  "use strict";

  // Progress bars get their width from data-width (inline styles are blocked by our CSP).
  document.querySelectorAll("[data-width]").forEach(function (el) {
    el.style.width = el.dataset.width + "%";
  });

  // Confirm dialogs for destructive forms.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.dataset.confirm)) e.preventDefault();
    });
  });

  // ---- Live scan progress -------------------------------------------------
  var box = document.getElementById("scan-progress");
  if (box) {
    var bar = document.getElementById("progress-bar");
    var stage = document.getElementById("progress-stage");
    var poll = function () {
      fetch(box.dataset.statusUrl, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          bar.style.width = d.progress + "%";
          stage.textContent = (d.stage || "Working") + "…";
          if (d.status === "completed" || d.status === "failed") {
            window.location.reload();
          } else {
            setTimeout(poll, 1500);
          }
        })
        .catch(function () { setTimeout(poll, 3000); });
    };
    setTimeout(poll, 1200);
  }

  // ---- Charts -------------------------------------------------------------
  var dataEl = document.getElementById("chart-data");
  if (dataEl && window.Chart) {
    var d = JSON.parse(dataEl.textContent || "{}");
    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "#1f2c47";
    var palette = ["#22d3c5", "#6366f1", "#f59e0b", "#ec4899", "#10b981", "#3b82f6", "#ef4444", "#a855f7"];

    var make = function (id, type, labels, values, colors, extra) {
      var canvas = document.getElementById(id);
      if (!canvas || !labels || !labels.length) return;
      new Chart(canvas, {
        type: type,
        data: { labels: labels, datasets: [{ data: values, backgroundColor: colors, borderWidth: 0, borderRadius: type === "bar" ? 6 : 0 }] },
        options: Object.assign({
          responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: type === "doughnut", position: "bottom" } },
          scales: type === "bar" ? { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { grid: { display: false } } } : {}
        }, extra || {})
      });
    };

    if (d.perDay) make("chart-perday", "bar", d.perDay.labels, d.perDay.values, "#22d3c5");
    if (d.grades) {
      make("chart-grades", "doughnut", d.grades.labels, d.grades.values,
        ["#16a34a", "#65a30d", "#ca8a04", "#ea580c", "#b91c1c"]);
    }
    if (d.severity) {
      make("chart-severity", "bar", d.severity.labels, d.severity.values,
        ["#b91c1c", "#ea580c", "#ca8a04", "#2563eb", "#64748b"]);
    }
    if (d.dns) make("chart-dns", "doughnut", d.dns.labels, d.dns.values, palette);

    // Charts inside hidden tabs need a resize when first shown; Chart.js handles this on its own.
  }

  // ---- Subdomain filter ---------------------------------------------------
  var filter = document.getElementById("sub-filter");
  if (filter) {
    filter.addEventListener("input", function () {
      var q = filter.value.trim().toLowerCase();
      document.querySelectorAll("#sub-table tbody tr").forEach(function (tr) {
        tr.hidden = q && tr.textContent.toLowerCase().indexOf(q) === -1;
      });
    });
  }
})();
