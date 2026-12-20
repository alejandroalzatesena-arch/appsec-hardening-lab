# ⚠️ Advertencia de uso autorizado

**LEE ESTO ANTES DE EJECUTAR CUALQUIER COMANDO.**

Este repositorio contiene código **intencionalmente vulnerable**. Existe solo para:

- Formación en seguridad de aplicaciones (AppSec).
- Práctica local en un entorno aislado (`localhost` / Docker).
- Sistemas de los que seas propietario o para los que tengas **autorización explícita y por escrito**.

## No está permitido

- Ejecutar los payloads contra aplicaciones, dominios o IPs de terceros.
- Exponer `vulnerable-api` a Internet o a una red compartida.
- Usar lo aprendido aquí para acceder sin autorización a sistemas ajenos.

El runtime está diseñado para escuchar en `127.0.0.1` mediante la asignación de puertos de Docker Compose. **No cambies los puertos a `0.0.0.0` ni publiques el servicio en una red pública.**

La explotación no autorizada de sistemas informáticos puede constituir un delito (p. ej. LOPJ / CFAA y normativas equivalentes). El autor de este laboratorio no se hace responsable del uso indebido del mismo.
