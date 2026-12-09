/* Elementos comunes del sitio: catálogo de documentos, barra superior y pie. */
(function () {
  const REPO_URL = "https://github.com/GabrielaCohailaAlvaradoE/RustDesk_SOII";

  // Rutas relativas a la raíz del repositorio (GitHub Pages publica la rama main desde /).
  const DOCS = [
    { id: "informe-u2", group: "Informes", type: "pdf", src: "Informe_U2_Diseno_RustDesk.pdf",
      title: "Informe de Proyecto N.º 02 — Diseño (Unidad II)",
      desc: "Requerimientos, arquitectura lógica y física, infraestructura, red, seguridad, modelo de datos y viabilidad." },
    { id: "informe-u1", group: "Informes", type: "md", src: "INFORME_CIENTIFICO_01_RUSTDESK.md",
      title: "Informe Científico N.º 01 (Unidad I)",
      desc: "Estado del arte, brecha identificada, propuesta conceptual y plan de validación con normas APA 7." },
    { id: "metodologia", group: "Informes", type: "md", src: "SECCION_3_METODOLOGIA.md",
      title: "Metodología y matriz de 40 artículos",
      desc: "Estrategia de búsqueda, criterios de inclusión y exclusión y matriz comparativa de la literatura." },
    { id: "presentacion-u2", group: "Presentación", type: "slides", src: "Presentacion_RustDesk_U2.pdf",
      title: "Presentación — Unidad II",
      desc: "13 diapositivas: problema, arquitectura, red, seguridad, agente, prueba de concepto y viabilidad." },
    { id: "manual-despliegue", group: "Manuales", type: "md", src: "docs/MANUAL_DESPLIEGUE.md",
      title: "Manual de Despliegue",
      desc: "Instalación del servidor Debian 12 con Docker, configuración de RustDesk y del agente Windows." },
    { id: "manual-usuario", group: "Manuales", type: "md", src: "docs/MANUAL_USUARIO.md",
      title: "Manual de Usuario",
      desc: "Uso del dashboard por el supervisor y funcionamiento del agente para el trabajador." },
    { id: "readme", group: "Repositorio", type: "md", src: "README.md",
      title: "README del repositorio",
      desc: "Descripción general, estado de la arquitectura y guía rápida." }
  ];

  const NAV = [
    { key: "inicio", label: "Inicio", href: "index.html" },
    { key: "documentos", label: "Documentos", href: "site/ver.html?doc=informe-u2" },
    { key: "presentacion", label: "Presentación", href: "site/ver.html?doc=presentacion-u2" },
    { key: "manuales", label: "Manuales", href: "site/ver.html?doc=manual-despliegue" },
    { key: "codigo", label: "Código", href: "site/codigo.html" },
    { key: "evidencias", label: "Evidencias", href: "site/evidencias.html" }
  ];

  function chrome(active) {
    const base = document.body.dataset.base || "";
    const header = document.createElement("header");
    header.className = "topbar";
    header.innerHTML = `
      <div class="wrap">
        <a class="brand" href="${base}index.html">
          <span class="brand-mark">RD</span>
          <span>RustDesk SO II<small>UNIVERSIDAD PRIVADA DE TACNA</small></span>
        </a>
        <button class="nav-toggle" aria-expanded="false" aria-controls="mainnav">Menú</button>
        <nav class="nav" id="mainnav">
          ${NAV.map(n => `<a href="${base}${n.href}" ${n.key === active ? 'aria-current="page"' : ""}>${n.label}</a>`).join("")}
          <a href="${REPO_URL}" target="_blank" rel="noopener">GitHub ↗</a>
        </nav>
      </div>`;
    document.body.prepend(header);
    const btn = header.querySelector(".nav-toggle");
    const nav = header.querySelector(".nav");
    btn.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      btn.setAttribute("aria-expanded", String(open));
    });

    const footer = document.createElement("footer");
    footer.className = "site-foot";
    footer.innerHTML = `
      <div class="wrap">
        <span>Sistemas Operativos II · Universidad Privada de Tacna · 2026</span>
        <span>Docente: Ing. Renzo Taco Coayla · <a href="${REPO_URL}" target="_blank" rel="noopener">Repositorio en GitHub</a></span>
      </div>`;
    document.body.append(footer);
  }

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  window.SITE = { REPO_URL, DOCS, chrome, esc };
})();
