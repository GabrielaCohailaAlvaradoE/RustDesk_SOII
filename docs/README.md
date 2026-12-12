# Documentación del proyecto

**Tracking and Analyzing Remote Desktop Connection Logs using RustDesk** · Sistemas Operativos II · Universidad Privada de Tacna

Índice de toda la documentación del repositorio, ordenada según los entregables del proyecto integrador.

## Unidad I — Investigación y estado del arte

| Documento | Contenido |
| --- | --- |
| [Informe Científico N.º 01](../INFORME_CIENTIFICO_01_RUSTDESK.md) | Estado del arte, brecha, propuesta conceptual y plan de validación (APA 7) |
| [Metodología](../SECCION_3_METODOLOGIA.md) | Estrategia de búsqueda, criterios de inclusión y exclusión, matriz de 40 artículos |
| [Matriz de revisión (Excel)](investigacion/matriz_revision.xlsx) | Los 40 artículos por eje temático, con filtros y hoja de resumen |
| [Fuentes bibliográficas](investigacion/FUENTES.md) | Referencias de los informes U1 y U2 en formato APA 7 |

## Unidad II — Diseño de la solución

| Documento | Contenido |
| --- | --- |
| [Informe de Proyecto N.º 02 (PDF)](../Informe_U2_Diseno_RustDesk.pdf) | Documento de diseño completo |
| [Arquitectura](arquitectura/ARQUITECTURA.md) | Decisiones, arquitectura lógica en 5 capas, flujo de información, correlación y modelo de datos |
| [Red y despliegue](diagramas/RED_Y_DESPLIEGUE.md) | Topología WireGuard, segmentación, direccionamiento IP, firewall y diagrama de despliegue |
| [Diseño de seguridad](seguridad/DISENO_SEGURIDAD.md) | Zonas de confianza, 12 riesgos, 18 controles con su estado y matriz de permisos |
| [Requerimientos](requerimientos/REQUERIMIENTOS.md) | RF-01 a RF-14 y RNF-01 a RNF-12 con su estado en el código |
| [Plan de pruebas](plan_pruebas/PLAN_PRUEBAS.md) | Casos CP-01 a CP-18, 50 escenarios TCE, encuesta TAM y trazabilidad |
| [Presentación U2 (PDF)](../Presentacion_RustDesk_U2.pdf) | 13 diapositivas |

## Unidad III — Implementación

| Documento | Contenido |
| --- | --- |
| [Manual técnico](MANUAL_TECNICO.md) | Componentes, código, API, base de datos, configuración, seguridad, pruebas y operación |
| [Manual de despliegue](MANUAL_DESPLIEGUE.md) | Instalación del servidor Debian 12 y de las estaciones Windows |
| [Manual de usuario](MANUAL_USUARIO.md) | Uso del dashboard (supervisor) y del agente (trabajador) |
| [Evidencias de pruebas](evidencias/salida_pruebas_automatizadas.txt) | Salida de las 57 pruebas automatizadas (57/57) |
| Código fuente | [`server/`](../server/) (API y despliegue) y [`client/`](../client/) (agente Windows) |

Los diagramas de los documentos están en Mermaid: GitHub los muestra como imágenes al abrir cada archivo.
