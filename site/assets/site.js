/* Catálogo central del sitio, barra superior Bootstrap 5.3 y pie de página. */
(function () {
  const REPO_URL = "https://github.com/GabrielaCohailaAlvaradoE/RustDesk_SOII";

  // Rutas relativas a la raíz del repositorio (GitHub Pages publica la rama main desde /).
  const DOCS = [
    { id: "informe-u1-pdf", group: "Investigación", type: "pdf", src: "investigacion/informe.pdf",
      title: "Informe Científico N.º 01 (PDF)",
      desc: "Versión PDF paginada del informe de investigación y estado del arte (Unidad I)." },
    { id: "informe-u1", group: "Investigación", type: "md", src: "investigacion/INFORME_CIENTIFICO_01_RUSTDESK.md",
      title: "Informe Científico N.º 01 (Markdown APA 7)",
      desc: "Estado del arte, brecha forense identificada, propuesta conceptual y referencias APA 7." },
    { id: "metodologia", group: "Investigación", type: "md", src: "investigacion/SECCION_3_METODOLOGIA.md",
      title: "Metodología PRISMA y Matriz Analítica",
      desc: "Estrategia de búsqueda, criterios CI/CE y análisis detallado de los 40 artículos científicos." },
    { id: "catalogo-articulos", group: "Investigación", type: "md", src: "investigacion/articulos/CATALOGO_40_ARTICULOS.md",
      title: "Catálogo de 40 Artículos con DOI",
      desc: "Los 40 estudios arbitrados clasificados en los 4 ejes temáticos con enlaces DOI y transferibilidad." },
    { id: "fuentes", group: "Investigación", type: "md", src: "investigacion/FUENTES.md",
      title: "Compendio Bibliográfico APA 7",
      desc: "Listado completo de las 57 referencias de Unidad I y 77 referencias de Unidad II." },

    { id: "informe-u2", group: "Diseño", type: "pdf", src: "diseno/Informe_U2_Diseno_RustDesk.pdf",
      title: "Informe de Diseño Completo (51 págs. PDF)",
      desc: "Requerimientos, arquitectura 5 capas, topología WireGuard, seguridad ISO 27005/NIST y viabilidad económica." },
    { id: "arquitectura", group: "Diseño", type: "md", src: "diseno/arquitectura/ARQUITECTURA.md",
      title: "Arquitectura Lógica, Secuencia y Modelo ER",
      desc: "Decisiones de arquitectura, diagrama de 5 capas, correlación temporal y esquema entidad-relación." },
    { id: "diagramas", group: "Diseño", type: "md", src: "diseno/diagramas/RED_Y_DESPLIEGUE.md",
      title: "Diagramas de Red, Subredes L3 y Despliegue",
      desc: "Topología en estrella WireGuard, segmentación L3, reglas F01–F11 de nftables y despliegue Docker." },
    { id: "seguridad", group: "Diseño", type: "md", src: "diseno/seguridad/DISENO_SEGURIDAD.md",
      title: "Diseño de Seguridad (STRIDE + ISO 27001 / CSF 2.0)",
      desc: "Zonas Z0–Z4, evaluación de 12 riesgos, 18 controles de seguridad, matriz RBAC y Ley N.° 31572." },
    { id: "requerimientos", group: "Diseño", type: "md", src: "diseno/requerimientos/REQUERIMIENTOS.md",
      title: "Requerimientos Funcionales y No Funcionales",
      desc: "14 RF y 12 RNF priorizados con MoSCoW y verificados contra el despliegue real en VPS." },
    { id: "plan-pruebas", group: "Diseño", type: "md", src: "diseno/plan_pruebas/PLAN_PRUEBAS.md",
      title: "Plan y Resultados de Pruebas (CP-01 a CP-18)",
      desc: "Estrategia en 4 niveles, 58 pruebas automatizadas, casos CP verificados, TCE y evaluación TAM." },
    { id: "plan-implementacion", group: "Diseño", type: "md", src: "diseno/plan_implementacion/PLAN_IMPLEMENTACION.md",
      title: "Plan de Implementación Ejecutado (A01–A15)",
      desc: "Cronograma ejecutado en el VPS Debian 12, Hito H1 superado y gestión de cambios de ingeniería." },

    { id: "resultados-piloto", group: "Implementación", type: "md", src: "implementacion/evidencias/RESULTADOS_PILOTO_VPS.md",
      title: "Resultados Reales del Piloto en VPS Debian 12",
      desc: "5 hogares conectados por WireGuard, 3 495 latidos HTTPS, sesiones correlacionadas con Sysmon y consumo real." },

    { id: "manual-tecnico", group: "Manuales", type: "md", src: "manuales/tecnico/MANUAL_TECNICO.md",
      title: "Manual Técnico",
      desc: "Estructura interna del código, endpoints API REST, esquema SQLite WAL, seguridad y respaldo AES-256." },
    { id: "manual-despliegue", group: "Manuales", type: "md", src: "manuales/tecnico/MANUAL_DESPLIEGUE.md",
      title: "Manual de Despliegue (VPS Endurecido y Laboratorio)",
      desc: "Guía paso a paso para Debian 12 con WireGuard + nftables + Caddy TLS 1.3 y agentes Windows 11." },
    { id: "manual-usuario", group: "Manuales", type: "md", src: "manuales/usuario/MANUAL_USUARIO.md",
      title: "Manual de Usuario (Roles RBAC y Teletrabajador)",
      desc: "Uso del dashboard por Supervisor, Admin y Auditor, bot de Telegram y avisos de privacidad en Windows." },

    { id: "presentacion-u2", group: "Presentación", type: "slides", src: "presentacion/Presentacion_RustDesk_U2.pdf",
      title: "Diapositivas de Arquitectura y Diseño",
      desc: "Visor interactivo de diapositivas a pantalla completa." },
    { id: "guion-final", group: "Presentación", type: "md", src: "presentacion/GUION_SUSTENTACION_FINAL_25MIN.md",
      title: "Guion de Sustentación Final (25 min)",
      desc: "Estructura oficial: 5 min Investigación, 5 min Diseño, 10 min Implementación en vivo y 5 min Preguntas." },

    { id: "readme", group: "Repositorio", type: "md", src: "README.md",
      title: "README General del Repositorio",
      desc: "Resumen ejecutivo, árbol de directorios según rúbrica y métricas clave." }
  ];

  const SECTIONS = [
    { label: "Inicio", hash: "#inicio" },
    { label: "Problema", hash: "#problema" },
    { label: "Investigación", hash: "#investigacion" },
    { label: "Diseño", hash: "#diseno" },
    { label: "Implementación", hash: "#implementacion" },
    { label: "Resultados", hash: "#resultados" },
    { label: "Conclusiones", hash: "#conclusiones" },
    { label: "Referencias", hash: "#referencias" }
  ];

  function chrome(active) {
    const base = document.body.dataset.base || "";
    const isHome = active === "inicio";

    const header = document.createElement("nav");
    header.className = "navbar navbar-expand-xl navbar-dark rd-navbar sticky-top";
    header.innerHTML = `
      <div class="container">
        <a class="navbar-brand d-flex align-items-center gap-2 fw-bold" href="${base}index.html">
          <span class="brand-mark">RD</span>
          <span class="lh-1">RustDesk SO II<small class="d-block fw-medium">UPT · CICLO 2026-II</small></span>
        </a>
        <button class="navbar-toggler border-secondary" type="button" data-bs-toggle="collapse" data-bs-target="#rdMainNav" aria-controls="rdMainNav" aria-expanded="false" aria-label="Alternar navegación">
          <span class="navbar-toggler-icon"></span>
        </button>
        <div class="collapse navbar-collapse" id="rdMainNav">
          <ul class="navbar-nav ms-auto mb-2 mb-xl-0 align-items-xl-center gap-xl-1">
            ${SECTIONS.map(s => `
              <li class="nav-item">
                <a class="nav-link ${isHome && s.hash === "#inicio" ? "active" : ""}" href="${isHome ? s.hash : base + "index.html" + s.hash}">${s.label}</a>
              </li>`).join("")}
            <li class="nav-item ms-xl-2">
              <a class="nav-link ${active === "documentos" || active === "manuales" || active === "presentacion" ? "active text-info" : ""}" href="${base}site/ver.html?doc=informe-u2">Visor Docs</a>
            </li>
            <li class="nav-item">
              <a class="nav-link ${active === "codigo" ? "active text-info" : ""}" href="${base}site/codigo.html">Código</a>
            </li>
            <li class="nav-item">
              <a class="nav-link ${active === "evidencias" ? "active text-info" : ""}" href="${base}site/evidencias.html">Evidencias</a>
            </li>
            <li class="nav-item ms-xl-2 mt-2 mt-xl-0">
              <a class="btn btn-sm btn-outline-info fw-semibold px-3" href="${REPO_URL}" target="_blank" rel="noopener">GitHub ↗</a>
            </li>
          </ul>
        </div>
      </div>`;
    document.body.prepend(header);

    // Fallback toggle si Bootstrap JS aún no terminó de cargar
    const toggler = header.querySelector(".navbar-toggler");
    const collapseEl = header.querySelector("#rdMainNav");
    if (toggler && collapseEl) {
      toggler.addEventListener("click", () => {
        if (!window.bootstrap) {
          collapseEl.classList.toggle("show");
        }
      });
    }

    const footer = document.createElement("footer");
    footer.className = "site-foot py-4 mt-5";
    footer.innerHTML = `
      <div class="container d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <strong class="text-white">Tracking and Analyzing Remote Desktop Connection Logs using RustDesk</strong><br>
          <span>Sistemas Operativos II · Ciclo 2026-II · EPIS — Facultad de Ingeniería · Universidad Privada de Tacna</span>
        </div>
        <div class="text-md-end">
          <span>Docente: Ing. Renzo Alberto Taco Coayla</span><br>
          <a href="${REPO_URL}" target="_blank" rel="noopener">Repositorio Oficial en GitHub ↗</a> ·
          <a href="${base}site/ver.html?doc=guion-final">Guion Sustentación 25 min</a>
        </div>
      </div>`;
    document.body.append(footer);
  }

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  window.SITE = { REPO_URL, DOCS, SECTIONS, chrome, esc };
})();
