/* Reflex countdown (spec 5.10.2): updates every <time class="countdown"> once a
   second from its server-generated datetime attribute. Static file, no inline
   script, no network access, no eval. */
(function () {
  "use strict";

  function pad(n) {
    return (n < 10 ? "0" : "") + n;
  }

  function left(ms) {
    if (ms <= 0) {
      return "deadline passed";
    }
    var total = Math.floor(ms / 1000);
    var hours = Math.floor(total / 3600);
    var minutes = Math.floor((total % 3600) / 60);
    var seconds = total % 60;
    if (hours > 0) {
      return hours + "h " + pad(minutes) + "m left";
    }
    return minutes + "m " + pad(seconds) + "s left";
  }

  function start() {
    var nodes = document.querySelectorAll("time.countdown");
    var items = [];
    for (var i = 0; i < nodes.length; i++) {
      var at = Date.parse(nodes[i].getAttribute("datetime"));
      if (!isNaN(at)) {
        items.push({ node: nodes[i], at: at, label: nodes[i].textContent });
      }
    }
    if (items.length === 0) {
      return;
    }
    function tick() {
      var now = Date.now();
      for (var j = 0; j < items.length; j++) {
        items[j].node.textContent = items[j].label + " (" + left(items[j].at - now) + ")";
      }
    }
    tick();
    window.setInterval(tick, 1000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
