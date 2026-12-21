# Historial de cambios

## Sin publicar

- Se puede cifrar la configuración, incluidas las claves de API, mediante un archivo de clave
  externo. Consulta el [alcance y la activación del cifrado](SECURITY.md#cifrado-opcional-de-ajustes).
- Ajustes muestra un aviso cuando la configuración está bloqueada. Las pruebas de interfaz
  verifican el enmascaramiento de claves y el reintento con una API simulada.
- La navegación se adapta a pantallas estrechas para que los avisos se lean sin desplazamiento lateral.
- Las pruebas esperan a que termine el cierre antes de liberar SQLite y cierran los sockets TLS
  del servidor de prueba incluso cuando falla el controlador.

- Las copias de SQLite se conservan por separado aunque se creen en el mismo segundo.
  En sistemas POSIX, las nuevas carpetas internas de datos, informes y capturas se crean
  con permisos de acceso solo para su propietario. Las carpetas existentes conservan sus permisos.
- La validación de nombres de cuenta rechaza nombres inválidos y duplicados dentro del mismo
  proyecto. La consulta de duplicados evita cargar las contraseñas.
- Git ignora por defecto archivos de entorno privados, el entorno virtual del navegador
  y bases de datos locales con sus copias y archivos auxiliares.
- El README explica qué datos recibe un proveedor de IA en la nube y cómo se almacenan las claves.
- La versión declarada del paquete del frontend coincide con la de la aplicación.
- Se corrigieron los entornos de pruebas de Linux y Windows en `1f89ebc`.
- La guía de uso explica el cifrado opcional de ajustes (sección 4.7) y el README cómo ejecutar el test de interfaz.
- Un test del navegador espera a que la sesión registre su estado final, que se escribe al terminar el cierre.

## v1.3.0 · 21 de diciembre de 2026

- Se publicó la versión con navegador opcional y la guía de uso actualizada.

## v1.2.1 · 21 de diciembre de 2026

- Se corrigió la espera al finalizar procesos con salidas abiertas en versiones de Python anteriores a 3.13.

## v1.2 · 21 de diciembre de 2026

- Se limitó el acceso a la aplicación al equipo local y se ocultaron las claves de API en la interfaz.
