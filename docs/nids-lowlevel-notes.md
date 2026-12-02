# OwlEyeEngine - Notas Técnicas de Bajo Nivel (NIDS)

## 1. Registros y rendimiento
Los registros de CPU son el almacenamiento más rápido y más volátil: no persisten entre procesos ni tras un cambio de contexto.

Implicaciones en motores de red:
- Mover datos innecesariamente entre registros y RAM aumenta la latencia por paquete.
- El exceso de hilos dispara los *context switches* y reduce el *throughput* útil.

## 2. Context switch y costo real
En cada cambio de contexto, el scheduler guarda registros/metadata del proceso saliente, carga los del entrante y provoca rehidratación indirecta de cachés/TLB.

Recomendaciones:
- Preferir pipelines *event-driven* o buffers acotados (`deque` / BPF ring buffers).
- Evitar crear/destruir hilos por request o paquete.
- Medir *context switches/s*, tiempo en *kernel mode* y latencia p95/p99.

## 3. Privilegios y espacio de usuario
Los registros de control (como `CR3` en x86) son privilegiados; *user-space* debe interactuar mediante syscalls, eBPF tracepoints o `CAP_NET_RAW` mínimo para sensores de paquetes.

## 4. Correlación en OwlEyeEngine (`nids/`)
El subsistema `nids/` captura tráfico TCP/UDP/ICMP y evalúa patrones anómalos en ventana deslizante acotada:
- Acceso a puertos sensibles (`21, 23, 2323, 445, 3389, 4444, 31337`).
- Escaneo de puertos (*Port Scan*).
- Inundación TCP SYN (*SYN Flood*).
- Picos abruptos de tráfico (*Burst*).
