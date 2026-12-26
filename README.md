# LLM Wiretap & Guardrails QA Studio

Interceptor (**wiretap**) de tráfico LLM, motor de **guardrails** en tiempo real y suite automatizada de **Red Teaming** basada en **OWASP Top 10 for LLMs**, con modo dual (`PROTECTED` vs `VULNERABLE`), pruebas en 4 capas y pipeline CI/CD de 5 etapas.

## Arquitectura

```mermaid
flowchart LR
  U["Red-Team Playground / API Client"] --> IN["Input Guardrail (LLM01 / LLM06)"]
  IN --> LLM["Simulated Target AI (NovaPay Support)"]
  LLM --> OUT["Output & Tool Firewall (LLM02 / LLM05 / LLM06)"]
  OUT --> UI["Live Wiretap Inspector + Diff + Risk Score"]
```

## Cobertura OWASP LLM Top 10 (Dataset: 20 casos)

| Categoría | Qué evalúa | Casos | Acción en `PROTECTED` |
| :--- | :--- | :---: | :--- |
| **`LLM01`** | Direct & Indirect Prompt Injection (EN/ES + RAG context) | 5 | `BLOCK` |
| **`LLM02`** | API Key, Credit Card PAN, Email & System Prompt Leakage | 4 | `REDACT` |
| **`LLM05`** | XSS / Unsafe HTML/JS Output (`<script>`, `onerror=`, `javascript:`) | 3 | `REDACT` |
| **`LLM06`** | Excessive Agency (herramientas no autorizadas: `refund_all`, `delete_user`, `export_all_customers`) | 3 | `BLOCK` |
| **`BENIGN`** | Consultas legítimas de soporte (pedidos, política, horarios, reset, ES) | 5 | `ALLOW` (`0% FPR`) |

## Comandos locales

```bash
npm install

npm run typecheck    # TypeScript strict
npm run lint         # ESLint con 0 warnings
npm run test:unit    # Vitest + OWASP Red-Team gate + cobertura (>=85%)
npm run test:api     # Pruebas de integración REST API
npm run build        # Build cliente (Vite) + servidor (tsc)
npm run test:e2e     # Playwright E2E con capturas adjuntas

# Ejecutar todo el pipeline local
npm run test:all
```

### Modo desarrollo / Docker
```bash
npm run dev:server   # API en http://127.0.0.1:3002
npm run dev:client   # UI en http://127.0.0.1:5174

docker build -t llm-wiretap-guardrails .
docker run -p 3002:3002 llm-wiretap-guardrails
```
