"use strict";
(() => {
  const form = document.getElementById("login");
  const field = document.getElementById("token");
  const problem = document.getElementById("problem");
  const button = form.querySelector("button");

  function open(assets) {
    form.hidden = true;
    const style = document.createElement("link");
    style.rel = "stylesheet";
    style.href = `/a/${assets}/app.css`;
    const script = document.createElement("script");
    script.src = `/a/${assets}/app.js`;
    script.onerror = () => { sessionStorage.clear(); form.hidden = false; };
    document.head.append(style, script);
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    button.disabled = true;
    problem.textContent = "";
    try {
      const resp = await fetch("/api/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: field.value.trim() }),
      });
      if (resp.ok) {
        const session = await resp.json();
        sessionStorage.setItem("token", session.token);
        sessionStorage.setItem("assets", session.assets);
        field.value = "";
        open(session.assets);
      } else if (resp.status === 409) {
        problem.textContent = "Sesi lain masih aktif. Keluar dari sana, atau tunggu 3 menit setelah tab itu ditutup.";
      } else {
        problem.textContent = "Token salah.";
      }
    } catch {
      problem.textContent = "Server tidak menjawab.";
    }
    button.disabled = false;
  });

  const assets = sessionStorage.getItem("assets");
  if (/^[0-9a-f]{64}$/.test(assets || "")) open(assets);
  else form.hidden = false;
})();
