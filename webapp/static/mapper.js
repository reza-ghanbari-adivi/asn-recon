/* Attack surface mapper — self-hosted SVG graph, charts and job polling.
 * No external dependencies; works under the dashboard's strict CSP. */
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var TYPE_ORDER = ["domain", "hostname", "ip", "service"];
  var TYPE_LABEL = { domain: "Domain", hostname: "Hostname", ip: "IP address", service: "Service" };
  var COLUMNS = {
    domain: { x: 30, w: 200 },
    hostname: { x: 280, w: 230 },
    ip: { x: 570, w: 160 },
    service: { x: 790, w: 150 }
  };
  var NODE_H = 30;
  var ROW_H = 38;
  var PAD_TOP = 34;
  var PAD_BOTTOM = 34;

  var dataCache = {};

  // -- tiny DOM helpers -----------------------------------------------------

  function $(selector, root) {
    return (root || document).querySelector(selector);
  }

  function $all(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (var key in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, key) && attrs[key] !== null && attrs[key] !== undefined) {
          node.setAttribute(key, String(attrs[key]));
        }
      }
    }
    return node;
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function truncate(text, max) {
    text = String(text === undefined || text === null ? "" : text);
    return text.length > max ? text.slice(0, max - 1) + "…" : text;
  }

  function clamp(value, min, max) {
    return Math.max(min, Math.min(max, value));
  }

  function badge(text, cls) {
    return el("span", "badge " + (cls || "sev-unknown"), text);
  }

  function loadJobData(url) {
    if (!url) return Promise.reject(new Error("missing data URL"));
    if (!dataCache[url]) {
      dataCache[url] = fetch(url, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Accept": "application/json" }
      }).then(function (response) {
        if (!response.ok) throw new Error("HTTP " + response.status);
        return response.json();
      });
    }
    return dataCache[url];
  }

  // -- new job form enhancements -------------------------------------------

  function initJobForm() {
    var toggle = document.getElementById("activeScanToggle");
    var fields = document.getElementById("activeScanFields");
    if (toggle && fields) {
      var syncActive = function () { fields.hidden = !toggle.checked; };
      toggle.addEventListener("change", syncActive);
      syncActive();
    }

    var scopeSelect = $("[data-scope-select]");
    if (scopeSelect) {
      var hint = $(scopeSelect.getAttribute("data-scope-target"));
      var updateHint = function () {
        var option = scopeSelect.options[scopeSelect.selectedIndex];
        if (!option || !hint) return;
        clear(hint);
        hint.appendChild(document.createTextNode("Authorized root domains: "));
        hint.appendChild(el("span", "mono", option.getAttribute("data-domains") || "none"));
        hint.appendChild(document.createTextNode(" · Authorized IP ranges: "));
        hint.appendChild(el("span", "mono", option.getAttribute("data-cidrs") || "none"));
      };
      scopeSelect.addEventListener("change", updateHint);
    }
  }

  // -- job status polling ---------------------------------------------------

  function initJobPolling() {
    var box = $("[data-job-poll]");
    if (!box) return;
    var url = box.getAttribute("data-status-url");
    if (!url || !window.fetch) return;
    var initial = box.getAttribute("data-status") || "";
    var stage = $("[data-job-stage]", box);
    var progress = $("[data-job-progress]", box);
    var bar = $("[data-job-bar]", box);
    var badgeEl = $("[data-job-badge]", box);
    var note = $("[data-job-note]", box);
    var failures = 0;
    var timer = window.setInterval(function () {
      fetch(url, {
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Accept": "application/json" }
      }).then(function (response) {
        if (!response.ok) throw new Error("HTTP " + response.status);
        return response.json();
      }).then(function (data) {
        failures = 0;
        if (stage && data.stage) stage.textContent = data.stage;
        if (progress && typeof data.progress === "number") progress.textContent = data.progress + "%";
        if (bar && typeof data.progress === "number") bar.style.width = data.progress + "%";
        if (badgeEl && data.status) badgeEl.textContent = data.status;
        if (data.status === "done" || data.status === "failed") {
          window.clearInterval(timer);
          window.location.reload();
        } else if (data.status !== initial) {
          window.clearInterval(timer);
          window.location.reload();
        }
      }).catch(function () {
        failures += 1;
        if (note && failures === 2) {
          note.textContent = "Connection to the server was interrupted; still retrying…";
        }
      });
    }, 1500);
  }

  // -- SVG charts -----------------------------------------------------------

  function chartEmpty(box, message) {
    clear(box);
    box.appendChild(el("div", "mp-chart-empty", message));
  }

  function renderRiskDonut(box, data) {
    var risk = (data && data.risk) || {};
    var high = Number(box.getAttribute("data-risk-high") || risk.High || 0);
    var medium = Number(box.getAttribute("data-risk-medium") || risk.Medium || 0);
    var low = Number(box.getAttribute("data-risk-low") || risk.Low || 0);
    var info = Number(box.getAttribute("data-risk-info") || risk.Info || 0);
    var segs = [
      { label: "High", count: high, color: "#d23f4d" },
      { label: "Medium", count: medium, color: "#d6a020" },
      { label: "Low", count: low, color: "#1f9d55" },
      { label: "Info", count: info, color: "#64748b" }
    ];
    var total = segs.reduce(function (sum, seg) { return sum + seg.count; }, 0);
    if (!total) {
      chartEmpty(box, "No open services were mapped, so there is no risk distribution yet.");
      return;
    }
    var svg = svgEl("svg", { viewBox: "0 0 420 200", role: "img", "aria-label": "Service risk distribution" });
    svg.appendChild(svgEl("circle", { cx: 100, cy: 100, r: 58, fill: "none", stroke: "#eef1f6", "stroke-width": 24 }));
    var offset = 0;
    segs.forEach(function (seg) {
      if (!seg.count) return;
      var share = (seg.count / total) * 100;
      svg.appendChild(svgEl("circle", {
        cx: 100, cy: 100, r: 58, fill: "none", stroke: seg.color, "stroke-width": 24,
        pathLength: 100,
        "stroke-dasharray": share.toFixed(3) + " " + (100 - share).toFixed(3),
        "stroke-dashoffset": (-offset).toFixed(3),
        transform: "rotate(-90 100 100)"
      }));
      offset += share;
    });
    var totalText = svgEl("text", { x: 100, y: 98, "text-anchor": "middle", "font-size": 26, "font-weight": 800, fill: "#16202e" });
    totalText.textContent = String(total);
    svg.appendChild(totalText);
    var subText = svgEl("text", { x: 100, y: 117, "text-anchor": "middle", "font-size": 11, fill: "#7a8798" });
    subText.textContent = "services";
    svg.appendChild(subText);
    segs.forEach(function (seg, index) {
      var y = 46 + index * 32;
      svg.appendChild(svgEl("rect", { x: 205, y: y - 10, width: 12, height: 12, rx: 3, fill: seg.color }));
      var label = svgEl("text", { x: 226, y: y, "font-size": 12, fill: "#16202e" });
      label.textContent = seg.label + " risk";
      svg.appendChild(label);
      var value = svgEl("text", { x: 400, y: y, "text-anchor": "end", "font-size": 12, "font-weight": 600, fill: "#16202e" });
      value.textContent = seg.count + " (" + Math.round((seg.count / total) * 100) + "%)";
      svg.appendChild(value);
    });
    clear(box);
    box.appendChild(svg);
  }

  function renderProductsChart(box, data) {
    var counts = {};
    (data.services || []).forEach(function (service) {
      var name = String(service.product || service.service || ("port " + service.port)).trim();
      if (!name) name = "port " + service.port;
      counts[name] = (counts[name] || 0) + 1;
    });
    var rows = Object.keys(counts).map(function (name) {
      return { name: name, count: counts[name] };
    }).sort(function (a, b) {
      return b.count - a.count || a.name.localeCompare(b.name);
    }).slice(0, 8);
    if (!rows.length) {
      chartEmpty(box, "No open services were observed. Enable active service discovery to map ports and products.");
      return;
    }
    var max = rows[0].count;
    var rowH = 30;
    var top = 10;
    var width = 560;
    var height = top * 2 + rows.length * rowH;
    var svg = svgEl("svg", { viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": "Top exposed services" });
    var trackX = 195;
    var trackW = 290;
    rows.forEach(function (row, index) {
      var y = top + index * rowH;
      var group = svgEl("g");
      var title = svgEl("title");
      title.textContent = row.name + " — " + row.count + " endpoint(s)";
      group.appendChild(title);
      var label = svgEl("text", { x: 0, y: y + 17, "font-size": 11.5, fill: "#16202e" });
      label.textContent = truncate(row.name, 26);
      group.appendChild(label);
      group.appendChild(svgEl("rect", { x: trackX, y: y + 5, width: trackW, height: 14, rx: 7, fill: "#eef1f6" }));
      var barWidth = Math.max(4, Math.round((trackW * row.count) / max));
      group.appendChild(svgEl("rect", { x: trackX, y: y + 5, width: barWidth, height: 14, rx: 7, fill: "#4f6bed" }));
      var count = svgEl("text", { x: 552, y: y + 17, "text-anchor": "end", "font-size": 11.5, "font-weight": 700, fill: "#16202e" });
      count.textContent = String(row.count);
      group.appendChild(count);
      svg.appendChild(group);
    });
    clear(box);
    box.appendChild(svg);
  }

  function initCharts() {
    var riskBox = $('[data-chart="risk"]');
    if (riskBox) renderRiskDonut(riskBox, null);
    var productsBox = $('[data-chart="products"]');
    if (productsBox) {
      var url = productsBox.getAttribute("data-graph-url");
      loadJobData(url).then(function (data) {
        renderProductsChart(productsBox, data || {});
      }).catch(function () {
        chartEmpty(productsBox, "Could not load service data for this chart.");
      });
    }
  }

  // -- interactive graph ----------------------------------------------------

  function buildGraphModel(data) {
    var graph = (data && data.graph) || {};
    var nodes = graph.nodes || [];
    var edges = graph.edges || [];
    var byId = {};
    var adjacency = {};
    nodes.forEach(function (node) { byId[node.id] = node; });
    edges.forEach(function (edge) {
      if (!byId[edge.source] || !byId[edge.target]) return;
      (adjacency[edge.source] = adjacency[edge.source] || []).push(edge.target);
      (adjacency[edge.target] = adjacency[edge.target] || []).push(edge.source);
    });
    return { nodes: nodes, edges: edges, byId: byId, adjacency: adjacency };
  }

  function matchesQuery(node, query) {
    var pieces = [node.label, node.ip, node.service, node.product, node.version, node.risk];
    if (node.type === "hostname") {
      pieces = pieces.concat(node.ips || [], node.cname || [], node.sources || []);
    } else if (node.type === "ip") {
      pieces = pieces.concat(node.hostnames || [], node.ptr_names || []);
    } else if (node.type === "service") {
      pieces.push(String(node.port === undefined ? "" : node.port));
    }
    return pieces.filter(function (part) {
      return part !== null && part !== undefined && part !== "";
    }).join(" ").toLowerCase().indexOf(query) !== -1;
  }

  function capByType(candidates, model, direct, maxNodes) {
    var groups = {};
    candidates.forEach(function (node) {
      (groups[node.type] = groups[node.type] || []).push(node);
    });
    function degree(node) {
      return (model.adjacency[node.id] || []).length;
    }
    function score(node) {
      var value = 0;
      if (direct && direct[node.id]) value += 1000;
      if (node.in_scope) value += 40;
      value += Math.min(degree(node), 30);
      return value;
    }
    function compare(a, b) {
      return score(b) - score(a) || String(a.label).localeCompare(String(b.label));
    }
    Object.keys(groups).forEach(function (type) { groups[type].sort(compare); });
    var kept = {};
    var remaining = maxNodes;
    TYPE_ORDER.forEach(function (type) {
      var group = groups[type] || [];
      if (!group.length) return;
      var quota = Math.max(1, Math.floor((maxNodes * group.length) / candidates.length));
      for (var i = 0; i < group.length && quota > 0 && remaining > 0; i++) {
        if (!kept[group[i].id]) {
          kept[group[i].id] = true;
          quota -= 1;
          remaining -= 1;
        }
      }
    });
    candidates.slice().sort(compare).forEach(function (node) {
      if (remaining > 0 && !kept[node.id]) {
        kept[node.id] = true;
        remaining -= 1;
      }
    });
    return kept;
  }

  function filterGraph(model, types, query, maxNodes) {
    var allowed = {};
    model.nodes.forEach(function (node) {
      if (types[node.type]) allowed[node.id] = true;
    });
    var direct = null;
    var candidateIds;
    if (query) {
      direct = {};
      model.nodes.forEach(function (node) {
        if (allowed[node.id] && matchesQuery(node, query)) direct[node.id] = true;
      });
      candidateIds = {};
      Object.keys(direct).forEach(function (id) {
        candidateIds[id] = true;
        (model.adjacency[id] || []).forEach(function (neighbor) {
          if (allowed[neighbor]) candidateIds[neighbor] = true;
        });
      });
    } else {
      candidateIds = allowed;
    }
    var candidates = model.nodes.filter(function (node) { return candidateIds[node.id]; });
    var kept;
    if (candidates.length <= maxNodes) {
      kept = {};
      candidates.forEach(function (node) { kept[node.id] = true; });
    } else {
      kept = capByType(candidates, model, direct, maxNodes);
    }
    var nodes = candidates.filter(function (node) { return kept[node.id]; });
    var edges = model.edges.filter(function (edge) {
      return kept[edge.source] && kept[edge.target];
    });
    return { nodes: nodes, edges: edges, direct: direct };
  }

  function ipSort(a, b) {
    var pa = String(a).split(".");
    var pb = String(b).split(".");
    if (pa.length === 4 && pb.length === 4) {
      for (var i = 0; i < 4; i++) {
        var x = Number(pa[i]);
        var y = Number(pb[i]);
        if (!isNaN(x) && !isNaN(y) && x !== y) return x - y;
      }
    }
    return String(a).localeCompare(String(b));
  }

  function layoutGraph(nodes) {
    var byType = { domain: [], hostname: [], ip: [], service: [] };
    nodes.forEach(function (node) {
      (byType[node.type] = byType[node.type] || []).push(node);
    });
    var sorters = {
      domain: function (a, b) { return String(a.label).localeCompare(String(b.label)); },
      hostname: function (a, b) {
        return (b.in_scope ? 1 : 0) - (a.in_scope ? 1 : 0) || String(a.label).localeCompare(String(b.label));
      },
      ip: function (a, b) { return ipSort(a.label, b.label); },
      service: function (a, b) {
        return ipSort(a.ip || "", b.ip || "") || (Number(a.port) || 0) - (Number(b.port) || 0);
      }
    };
    var maxRows = 0;
    TYPE_ORDER.forEach(function (type) {
      byType[type].sort(sorters[type]);
      maxRows = Math.max(maxRows, byType[type].length);
    });
    var height = Math.max(300, maxRows * ROW_H + PAD_TOP + PAD_BOTTOM);
    var positions = {};
    TYPE_ORDER.forEach(function (type) {
      var list = byType[type];
      var column = COLUMNS[type];
      var layerHeight = list.length * ROW_H;
      var top = PAD_TOP + Math.max(0, (maxRows * ROW_H - layerHeight) / 2);
      list.forEach(function (node, index) {
        positions[node.id] = { x: column.x, y: top + index * ROW_H, w: column.w, h: NODE_H };
      });
    });
    return { positions: positions, width: 990, height: height };
  }

  function nodeSub(node) {
    if (node.type === "domain") {
      return (node.hostname_count || 0) + " hostname(s) · " + (node.ip_count || 0) + " IP(s)";
    }
    if (node.type === "hostname") {
      if (node.ptr) return "PTR record";
      if (node.sources && node.sources.length) return node.sources.join(" · ");
      return (node.ips || []).length + " IP(s)";
    }
    if (node.type === "ip") {
      if (!node.in_scope) return "external — not probed";
      if (node.ports && node.ports.length) return node.ports.length + " open port(s)";
      return (node.hostnames || []).length + " hostname(s)";
    }
    if (node.type === "service") {
      var text = node.product || node.service || "open";
      if (node.version) text += " " + node.version;
      return truncate(text, 20);
    }
    return "";
  }

  function nodeClass(node) {
    var classes = ["mp-node", "mp-node-" + node.type];
    if ((node.type === "hostname" || node.type === "ip") && node.in_scope === false) {
      classes.push("is-external");
    }
    if (node.type === "service") {
      classes.push("risk-" + String(node.risk || "info").toLowerCase());
    }
    return classes.join(" ");
  }

  function edgeClass(edge) {
    var classes = ["mp-edge"];
    if (edge.kind === "exposes") classes.push("is-exposes");
    else if (edge.kind === "dns") classes.push(edge.confirmed ? "is-confirmed" : "is-unconfirmed");
    return classes.join(" ");
  }

  function initGraph() {
    var stage = $("[data-mapper-graph]");
    if (!stage) return;
    var url = stage.getAttribute("data-graph-url");
    var emptyEl = $("[data-graph-empty]", stage);
    var statusEl = $("[data-graph-status]");
    var side = $("[data-graph-details]");
    var searchInput = $("[data-graph-search]");
    var typeBoxes = $all("[data-graph-type]");
    var maxSelect = $("[data-graph-max]");
    var fitButton = $("[data-graph-fit]");

    var svg = null;
    var model = null;
    var layoutRef = null;
    var filteredRef = null;
    var nodeElements = {};
    var edgeElements = [];
    var selectedId = null;
    var view = { x: 0, y: 0, w: 1000, h: 600 };
    var drag = null;
    var suppressClickUntil = 0;

    function resetSide() {
      if (!side) return;
      clear(side);
      side.appendChild(el("div", "mini-title", "Node details"));
      side.appendChild(el("p", "muted small", "Click a node in the graph to inspect its hostnames, addresses, services and URLs. Search or type filters narrow the graph."));
    }

    function addKv(dl, label, value) {
      dl.appendChild(el("dt", null, label));
      var dd = el("dd");
      if (Array.isArray(value)) {
        if (!value.length) {
          dd.appendChild(el("span", "muted", "—"));
        } else {
          value.forEach(function (item) {
            dd.appendChild(el("span", "chip mono", item));
            dd.appendChild(document.createTextNode(" "));
          });
        }
      } else if (value === null || value === undefined || value === "") {
        dd.appendChild(el("span", "muted", "—"));
      } else {
        dd.textContent = String(value);
      }
      dl.appendChild(dd);
    }

    function showNodeDetails(node) {
      if (!side || !node) return;
      clear(side);
      side.appendChild(el("div", "mini-title", (TYPE_LABEL[node.type] || "Node") + " details"));
      var heading = el("div", "strong", node.label);
      heading.style.wordBreak = "break-all";
      side.appendChild(heading);
      var badges = el("div", "mp-job-badges spaced-top");
      if (node.type === "domain") {
        badges.appendChild(node.authorized ? badge("Authorized root", "sev-info") : badge("Unauthorized", "sev-high"));
      } else {
        badges.appendChild(node.in_scope ? badge("In scope", "badge-ok") : badge("External — not probed", "sev-high"));
      }
      if (node.ptr) badges.appendChild(badge("PTR", "sev-unknown"));
      if (node.risk) badges.appendChild(badge(node.risk + " risk", "sev-" + String(node.risk).toLowerCase()));
      (node.sources || []).forEach(function (source) { badges.appendChild(badge(source, "kind-badge")); });
      side.appendChild(badges);
      var dl = el("dl", "kv");
      if (node.type === "domain") {
        addKv(dl, "Root domain", node.label);
        addKv(dl, "Hostnames", node.hostname_count || 0);
        addKv(dl, "IP addresses", node.ip_count || 0);
      } else if (node.type === "hostname") {
        addKv(dl, "Hostname", node.label);
        addKv(dl, "Root domain", node.domain);
        addKv(dl, "Scope", node.in_scope ? "In scope" : "External context only");
        addKv(dl, "Sources", (node.sources || []).join(", "));
        addKv(dl, "PTR record", node.ptr ? "Yes" : "No");
        addKv(dl, "IP addresses", node.ips || []);
        addKv(dl, "CNAME target(s)", node.cname || []);
        addKv(dl, "URLs", node.url_count || 0);
      } else if (node.type === "ip") {
        addKv(dl, "IP address", node.label);
        addKv(dl, "Scope", node.in_scope ? "In scope" : "External context only");
        addKv(dl, "In target ranges", node.in_range ? "Yes" : "No");
        addKv(dl, "PTR name(s)", node.ptr_names || []);
        addKv(dl, "Hostname(s)", node.hostnames || []);
        addKv(dl, "Open ports", (node.ports || []).map(String));
        addKv(dl, "Services", node.service_count || 0);
        addKv(dl, "Worst risk", node.risk || "");
        addKv(dl, "URLs", node.url_count || 0);
      } else if (node.type === "service") {
        addKv(dl, "IP address", node.ip);
        addKv(dl, "Port", node.port);
        addKv(dl, "Service", node.service || "");
        addKv(dl, "Product", node.product || "");
        addKv(dl, "Version", node.version || "");
        addKv(dl, "Risk", node.risk || "");
        addKv(dl, "Risk reason", node.risk_reason || "");
        addKv(dl, "TLS certificate names", node.tls_names || []);
        addKv(dl, "URLs", node.url_count || 0);
      }
      side.appendChild(dl);
      side.scrollTop = 0;
    }

    function selectNode(id) {
      selectedId = id;
      Object.keys(nodeElements).forEach(function (nodeId) {
        var nodeEl = nodeElements[nodeId];
        nodeEl.classList.remove("is-selected", "is-neighbor", "is-dim");
        if (!id) return;
        if (nodeId === id) nodeEl.classList.add("is-selected");
        else if ((model.adjacency[id] || []).indexOf(nodeId) !== -1) nodeEl.classList.add("is-neighbor");
        else nodeEl.classList.add("is-dim");
      });
      edgeElements.forEach(function (item) {
        item.el.classList.remove("is-active", "is-dim");
        if (!id) return;
        if (item.edge.source === id || item.edge.target === id) item.el.classList.add("is-active");
        else item.el.classList.add("is-dim");
      });
      if (id && model.byId[id]) showNodeDetails(model.byId[id]);
      else resetSide();
    }

    function applyView() {
      if (!svg) return;
      svg.setAttribute("viewBox", [view.x, view.y, view.w, view.h].map(function (n) { return n.toFixed(2); }).join(" "));
    }

    function fitView() {
      if (!layoutRef) return;
      view = { x: 0, y: 0, w: Math.max(layoutRef.width, 600), h: Math.max(layoutRef.height, 320) };
      applyView();
    }

    function zoomBy(factor, center) {
      if (!svg) return;
      var newW = clamp(view.w * factor, 140, 6000);
      var ratio = newW / view.w;
      var newH = view.h * ratio;
      var cx = center ? center.x : view.x + view.w / 2;
      var cy = center ? center.y : view.y + view.h / 2;
      view.x = cx - (cx - view.x) * ratio;
      view.y = cy - (cy - view.y) * ratio;
      view.w = newW;
      view.h = newH;
      applyView();
    }

    function clientToSvg(clientX, clientY) {
      if (!svg) return { x: 0, y: 0 };
      var point = svg.createSVGPoint();
      point.x = clientX;
      point.y = clientY;
      var ctm = svg.getScreenCTM();
      if (!ctm) return { x: 0, y: 0 };
      var transformed = point.matrixTransform(ctm.inverse());
      return { x: transformed.x, y: transformed.y };
    }

    function ensureSvg() {
      if (svg) return svg;
      svg = svgEl("svg", { "class": "mp-graph-svg", role: "img", "aria-label": "Attack surface graph" });
      stage.insertBefore(svg, stage.firstChild);

      svg.addEventListener("wheel", function (event) {
        event.preventDefault();
        var point = clientToSvg(event.clientX, event.clientY);
        zoomBy(event.deltaY > 0 ? 1.12 : 1 / 1.12, point);
      }, { passive: false });

      svg.addEventListener("pointerdown", function (event) {
        if (event.button !== undefined && event.button !== 0) return;
        var point = clientToSvg(event.clientX, event.clientY);
        drag = {
          startX: event.clientX,
          startY: event.clientY,
          last: point,
          moved: false
        };
        svg.classList.add("is-dragging");
      });

      window.addEventListener("pointermove", function (event) {
        if (!drag) return;
        var dxClient = event.clientX - drag.startX;
        var dyClient = event.clientY - drag.startY;
        if (!drag.moved && Math.sqrt(dxClient * dxClient + dyClient * dyClient) > 4) drag.moved = true;
        if (!drag.moved) return;
        var point = clientToSvg(event.clientX, event.clientY);
        view.x -= point.x - drag.last.x;
        view.y -= point.y - drag.last.y;
        drag.last = point;
        applyView();
      });

      function endDrag() {
        if (!drag) return;
        if (drag.moved) suppressClickUntil = Date.now() + 180;
        drag = null;
        svg.classList.remove("is-dragging");
      }
      window.addEventListener("pointerup", endDrag);
      window.addEventListener("pointercancel", endDrag);

      svg.addEventListener("click", function (event) {
        if (event.target !== svg) return;
        if (Date.now() < suppressClickUntil) return;
        selectNode(null);
      });

      return svg;
    }

    function renderGraph() {
      if (!model) return;
      try {
        ensureSvg();
        var types = {};
        typeBoxes.forEach(function (box) { types[box.value] = box.checked; });
        var query = ((searchInput && searchInput.value) || "").trim().toLowerCase();
        var maxNodes = parseInt((maxSelect && maxSelect.value) || "250", 10) || 250;
        var filtered = filterGraph(model, types, query, maxNodes);
        var layout = layoutGraph(filtered.nodes);
        layoutRef = layout;
        filteredRef = filtered;

        clear(svg);
        nodeElements = {};
        edgeElements = [];
        var edgeLayer = svgEl("g", { "class": "mp-edges" });
        var nodeLayer = svgEl("g", { "class": "mp-nodes" });
        svg.appendChild(edgeLayer);
        svg.appendChild(nodeLayer);

        filtered.edges.forEach(function (edge) {
          var source = layout.positions[edge.source];
          var target = layout.positions[edge.target];
          if (!source || !target) return;
          var sx = source.x + source.w;
          var sy = source.y + source.h / 2;
          var tx = target.x;
          var ty = target.y + target.h / 2;
          var dx = Math.max(36, Math.abs(tx - sx) * 0.45);
          var path = svgEl("path", {
            d: "M " + sx + " " + sy + " C " + (sx + dx) + " " + sy + ", " + (tx - dx) + " " + ty + ", " + tx + " " + ty,
            "class": edgeClass(edge)
          });
          var title = svgEl("title");
          title.textContent = edge.kind + (edge.sources && edge.sources.length ? " · " + edge.sources.join(", ") : "") +
            (edge.kind === "dns" && !edge.confirmed ? " (unconfirmed)" : "");
          path.appendChild(title);
          edgeLayer.appendChild(path);
          edgeElements.push({ edge: edge, el: path });
        });

        filtered.nodes.forEach(function (node) {
          var pos = layout.positions[node.id];
          if (!pos) return;
          var group = svgEl("g", { "class": nodeClass(node), "data-node-id": node.id, tabindex: "0", role: "button" });
          group.setAttribute("aria-label", (TYPE_LABEL[node.type] || node.type) + " " + node.label);
          group.appendChild(svgEl("rect", { x: pos.x, y: pos.y, width: pos.w, height: pos.h, rx: 8, ry: 8 }));
          var maxLabel = node.type === "hostname" ? 30 : (node.type === "domain" ? 26 : (node.type === "ip" ? 18 : 21));
          var main = svgEl("text", { x: pos.x + 10, y: pos.y + 13 });
          main.textContent = truncate(node.label, maxLabel);
          group.appendChild(main);
          var sub = svgEl("text", { x: pos.x + 10, y: pos.y + 24, "class": "mp-node-sub" });
          sub.textContent = truncate(nodeSub(node), maxLabel + 2);
          group.appendChild(sub);
          group.addEventListener("click", function (event) {
            if (Date.now() < suppressClickUntil) return;
            event.stopPropagation();
            selectNode(node.id);
          });
          group.addEventListener("keydown", function (event) {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              selectNode(node.id);
            }
          });
          nodeLayer.appendChild(group);
          nodeElements[node.id] = group;
        });

        var totalCount = model.nodes.length;
        var shownCount = filtered.nodes.length;
        if (!shownCount) {
          if (emptyEl) {
            emptyEl.hidden = false;
            emptyEl.textContent = totalCount
              ? "No nodes match the current search or filters."
              : "This job produced no graph nodes.";
          }
        } else if (emptyEl) {
          emptyEl.hidden = true;
        }
        if (statusEl) {
          if (query && filtered.direct) {
            var directCount = Object.keys(filtered.direct).length;
            statusEl.textContent = "Showing " + shownCount + " of " + totalCount + " nodes · " + directCount + " search match(es) plus neighbours";
          } else {
            statusEl.textContent = "Showing " + shownCount + " of " + totalCount + " nodes · " + filtered.edges.length + " edge(s)";
          }
        }

        if (selectedId && nodeElements[selectedId]) {
          selectNode(selectedId);
        } else {
          selectNode(null);
        }
        fitView();
      } catch (error) {
        if (emptyEl) {
          emptyEl.hidden = false;
          emptyEl.textContent = "The graph could not be rendered in this browser.";
        }
        if (statusEl) statusEl.textContent = "Graph error";
        if (window.console && window.console.error) window.console.error(error);
      }
    }

    loadJobData(url).then(function (data) {
      model = buildGraphModel(data || {});
      renderGraph();
      if (!model.nodes.length && statusEl) statusEl.textContent = "No graph nodes";
    }).catch(function () {
      if (emptyEl) {
        emptyEl.hidden = false;
        emptyEl.textContent = "Could not load graph data for this job.";
      }
      if (statusEl) statusEl.textContent = "Graph unavailable";
    });

    $all("[data-graph-zoom]").forEach(function (button) {
      button.addEventListener("click", function () {
        if (!model) return;
        zoomBy(button.getAttribute("data-graph-zoom") === "in" ? 1 / 1.25 : 1.25);
      });
    });
    if (fitButton) fitButton.addEventListener("click", function () { if (model) fitView(); });
    if (maxSelect) maxSelect.addEventListener("change", renderGraph);
    typeBoxes.forEach(function (box) { box.addEventListener("change", renderGraph); });
    if (searchInput) {
      var timer = null;
      searchInput.addEventListener("input", function () {
        window.clearTimeout(timer);
        timer = window.setTimeout(renderGraph, 140);
      });
    }
    resetSide();
  }

  // -- boot -----------------------------------------------------------------

  function init() {
    initJobForm();
    initJobPolling();
    initGraph();
    initCharts();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
