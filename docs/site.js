// Site script. GitHub star count for the nav button: one request per visit, kept for the
// session. Hidden until the repo has at least one star; the button works without it.
(function () {
  var el = document.getElementById("star-count");
  if (!el) return;
  var show = function (n) {
    if (typeof n === "number" && n > 0) {
      el.textContent = n >= 1000 ? (n / 1000).toFixed(1).replace(/\.0$/, "") + "k" : String(n);
      el.hidden = false;
    }
  };
  try { var c = sessionStorage.getItem("aks-stars"); if (c !== null) return show(+c); } catch (e) {}
  if (!window.fetch) return;
  fetch("https://api.github.com/repos/sri-teja/agentkeyscope", { headers: { Accept: "application/vnd.github+json" } })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (d) {
      if (d) { show(d.stargazers_count); try { sessionStorage.setItem("aks-stars", d.stargazers_count); } catch (e) {} }
    })
    .catch(function () {});
})();

// Copy buttons: the Clipboard API where allowed, else the older copy command.
(function () {
  function fallback(text) {
    var t = document.createElement("textarea");
    t.value = text; t.setAttribute("readonly", ""); t.style.position = "fixed"; t.style.opacity = "0";
    document.body.appendChild(t); t.select();
    var ok = false; try { ok = document.execCommand("copy"); } catch (e) {}
    document.body.removeChild(t);
    return ok ? Promise.resolve() : Promise.reject();
  }
  function copy(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () { return fallback(text); });
    }
    return fallback(text);
  }
  document.querySelectorAll("button.copy[data-copy]").forEach(function (btn) {
    btn.hidden = false;
    var label = btn.getAttribute("aria-label");
    btn.addEventListener("click", function () {
      copy(btn.getAttribute("data-copy")).then(function () {
        btn.classList.add("done");
        btn.setAttribute("aria-label", "Copied");
        setTimeout(function () { btn.classList.remove("done"); btn.setAttribute("aria-label", label); }, 1400);
      }, function () {});
    });
  });
})();
