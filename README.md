# Sistema de Gestión de Tickets — Seguridad en Accesos

Aplicación web desarrollada como parte del proyecto académico **Ciberseguridad II**, orientada a implementar un modelo de gestión de accesos basado en identidad federada, autenticación centralizada y control de acceso mediante roles.

El sistema utiliza **Flask** como framework web, **Keycloak** como proveedor de identidad (Identity Provider), **OpenID Connect (OIDC)** para la autenticación y un modelo **Role-Based Access Control (RBAC)** para administrar los permisos de los usuarios.

---
## Tecnologías

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" alt="Python">
&#x20; \<img src="[https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask&logoColor=white](https://img.shields.io/badge/Flask-000000?style=for-the-badge\&logo=flask\&logoColor=white)" alt="Flask">
&#x20; \<img src="[https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge\&logo=sqlite\&logoColor=white)" alt="SQLite">
&#x20; \<img src="[https://img.shields.io/badge/Keycloak-4D4D4D?style=for-the-badge&logo=keycloak&logoColor=white](https://img.shields.io/badge/Keycloak-4D4D4D?style=for-the-badge\&logo=keycloak\&logoColor=white)" alt="Keycloak">
&#x20; \<img src="[https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge\&logo=html5\&logoColor=white)" alt="HTML5">
&#x20; \<img src="[https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge\&logo=css3\&logoColor=white)" alt="CSS3">
&#x20; \<img src="[https://img.shields.io/badge/OAuth%202.0-EB5424?style=for-the-badge&logo=auth0&logoColor=white](https://img.shields.io/badge/OAuth%202.0-EB5424?style=for-the-badge\&logo=auth0\&logoColor=white)" alt="OAuth 2.0">
&#x20; \<img src="[https://img.shields.io/badge/OpenID%20Connect-F78C40?style=for-the-badge&logo=openid&logoColor=white](https://img.shields.io/badge/OpenID%20Connect-F78C40?style=for-the-badge\&logo=openid\&logoColor=white)" alt="OpenID Connect">
&#x20; \<img src="[https://img.shields.io/badge/JWT-000000?style=for-the-badge&logo=jsonwebtokens&logoColor=white](https://img.shields.io/badge/JWT-000000?style=for-the-badge\&logo=jsonwebtokens\&logoColor=white)" alt="JWT">
&#x20; \<img src="[https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge\&logo=linux\&logoColor=black)" alt="Linux">
\</p>
badge\&logo=linux\&logoColor=black)" alt="Linux"> \</p>



## Objetivo del proyecto

Desarrollar una aplicación de gestión de tickets que permita aplicar principios de seguridad en el control de acceso a recursos y operaciones.

La solución contempla:

- Autenticación centralizada mediante OpenID Connect.
- Integración con Keycloak como proveedor de identidad.
- Uso de Authorization Code Flow con PKCE S256.
- Validación de tokens JWT mediante las claves públicas publicadas por el endpoint JWKS.
- Autorización basada en roles y permisos (*RBAC*).
- Restricción de acceso a recursos según su propietario.
- Protección de rutas y operaciones mediante políticas de autorización.
- Registro de eventos relevantes para auditoría.

## Arquitectura general

La solución se organiza en los siguientes componentes:

| Componente | Función |
|---|---|
| Samba Active Directory | Directorio centralizado para la administración de identidades y grupos. |
| Keycloak | Proveedor de identidad encargado de la autenticación y emisión de tokens OIDC. |
| Flask | Aplicación web y API encargadas de gestionar los tickets y aplicar las políticas de autorización. |
| SQLite | Almacenamiento local de tickets, comentarios, perfiles, configuración y registros de auditoría. |
| Authlib | Integración del flujo OAuth 2.0 / OpenID Connect. |
| JWKS | Publicación de claves públicas utilizadas para verificar las firmas de los tokens JWT. |

### Flujo de autenticación

1. El usuario solicita iniciar sesión desde la aplicación.
2. Flask redirige al usuario hacia Keycloak mediante OpenID Connect.
3. Keycloak autentica al usuario y devuelve el resultado del proceso mediante el callback configurado.
4. La aplicación intercambia el código de autorización por los tokens correspondientes.
5. Se valida la firma y los claims relevantes de los tokens.
6. Se identifican los roles asociados al usuario.
7. La aplicación construye la identidad autenticada y establece una sesión.
8. Las solicitudes posteriores son autorizadas según los permisos asociados a sus roles.

El flujo implementado contempla `state`, `nonce` y PKCE con método `S256`.

## Modelo de control de acceso (RBAC)

La aplicación utiliza una matriz de roles y permisos definida en `rbac.py`.

Los permisos se representan mediante *scopes*, que determinan qué operaciones puede realizar cada tipo de usuario.

| Rol | Descripción |
|---|---|
| `ROL_ADMIN` | Administración general del sistema, usuarios, configuración, tickets, comentarios y auditoría. |
| `ROL_ANALISTA` | Consulta y gestión de tickets, comentarios, usuarios y estadísticas según los permisos asignados. |
| `ROL_AUDITOR` | Consulta de información, estadísticas y registros de auditoría. |
| `ROL_USUARIO` | Creación y consulta de sus propios tickets y comentarios, con restricciones de modificación. |
| `ROL_INVITADO` | Acceso limitado a estadísticas públicas. |

La autorización se realiza en el backend. La interfaz no constituye un mecanismo de seguridad: ocultar botones o secciones no sustituye la validación de permisos en el servidor.

### Principios aplicados

- **Least Privilege:** cada rol recibe únicamente los permisos que necesita.
- **Deny by Default:** las rutas protegidas requieren una política de autorización explícita.
- **Resource Ownership:** los usuarios con permisos limitados solo pueden acceder a los recursos que les pertenecen.
- **Server-side Authorization:** las decisiones de acceso se realizan en el servidor.
- **Separation of Authentication and Authorization:** la autenticación identifica al usuario; RBAC determina sus permisos.

## Funcionalidades

La aplicación contempla los siguientes módulos:

| Módulo | Funcionalidad |
|---|---|
| Autenticación | Inicio y cierre de sesión mediante Keycloak. |
| Gestión de tickets | Creación, consulta, modificación y eliminación según permisos. |
| Comentarios | Registro, consulta y eliminación de comentarios asociados a tickets. |
| Usuarios | Consulta de perfiles registrados en la aplicación. |
| Estadísticas | Consulta de información agregada según el alcance permitido. |
| Auditoría | Consulta de eventos registrados por el sistema. |
| Configuración | Consulta y modificación de parámetros administrativos. |
| API REST | Exposición de operaciones mediante endpoints JSON protegidos. |

## Tecnologías utilizadas

- **Python 3**
- **Flask 3**
- **Authlib**
- **Requests**
- **python-dotenv**
- **Cryptography**
- **SQLite**
- **Keycloak**
- **OpenID Connect**
- **JWT / JWKS**
- **HTML y CSS**

Las dependencias de Python se encuentran declaradas en `requirements.txt`.

## Estructura del repositorio

```text
Proyecto_ciberseguridadII/
│
├── Templates/          # Plantillas HTML de la aplicación
├── app/                # Recursos y componentes de la aplicación
├── certs/              # Certificados utilizados en el entorno
├── tools/              # Herramientas y scripts auxiliares
│
├── app.py              # Aplicación Flask y rutas
├── config.py           # Configuración y variables de entorno
├── rbac.py              # Matriz de roles y scopes
├── store.py             # Persistencia y operaciones SQLite
├── main.py              # Información del entorno de ejecución
├── run.py               # Archivo auxiliar de ejecución
├── style.css            # Estilos de la aplicación
├── requirements.txt     # Dependencias de Python
├── .gitignore           # Archivos excluidos del control de versiones
└── README.md            # Documentación del proyecto
```

## Requisitos

Para preparar el entorno de desarrollo se necesita:

- Python 3.10 o superior.
- pip.
- Git.
- Una instancia de Keycloak accesible desde el equipo donde se ejecuta Flask.
- Un cliente OIDC configurado en Keycloak.
- Certificados TLS válidos para las direcciones HTTPS utilizadas, cuando corresponda.

La integración con Samba Active Directory depende de la configuración del directorio y de su federación con Keycloak.

## Instalación y configuración

### 1. Clonar el repositorio

```bash
git clone https://github.com/Eloy-S/Proyecto_ciberseguridadII.git

cd Proyecto_ciberseguridadII
```

### 2. Crear un entorno virtual

```bash
python -m venv .venv
```

Activarlo en Linux:

```bash
source .venv/bin/activate
```

En Windows:

```powershell
.venv\Scripts\activate
```

### 3. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 4. Configurar las variables de entorno

Crear un archivo `.env` en la raíz del proyecto.

Ejemplo de configuración:

```env
# Seguridad de Flask
SECRET_KEY=REEMPLAZAR_POR_UNA_CLAVE_SEGURA

# Dirección pública de la aplicación
PUBLIC_URL=https://localhost:5000

# Metadatos OIDC de Keycloak
OIDC_METADATA_URL=http://keycloak.proyecto.lan:8080/realms/proyecto-accesos/.well-known/openid-configuration

# Cliente OIDC
OIDC_CLIENT_ID=cli-tickets-dev
OIDC_CLIENT_SECRET=

# Audiencia esperada para la API
API_AUDIENCE=cli-tickets-dev

# Base de datos
DB_PATH=tickets.db

# Servidor Flask
APP_HOST=127.0.0.1
APP_PORT=5000

# Certificados TLS de la aplicación
TLS_CERT=certs/app.pem
TLS_KEY=certs/app-key.pem

# CA utilizada para verificar certificados HTTPS
REQUESTS_CA_BUNDLE=certs/rootCA.pem
SSL_CERT_FILE=certs/rootCA.pem
```

**Importante:** los valores anteriores son un ejemplo de referencia y deben ajustarse al entorno real.

- `SECRET_KEY` debe ser una clave aleatoria y privada de al menos 32 caracteres.
- `OIDC_METADATA_URL` debe apuntar al documento de descubrimiento OIDC de la instancia Keycloak utilizada.
- `OIDC_CLIENT_SECRET` debe permanecer vacío únicamente cuando el cliente esté configurado como público y utilice PKCE, o contener el secreto cuando corresponda a un cliente confidencial.
- `API_AUDIENCE` debe coincidir con la audiencia configurada en los access tokens.
- Las rutas de certificados deben corresponder a archivos existentes.

Para generar una clave segura:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

La aplicación carga las variables desde `.env`. No se deben subir credenciales, secretos ni claves privadas al repositorio.

### 5. Configurar Keycloak

En Keycloak se debe disponer de:

- Un realm para el proyecto.
- Un cliente OIDC asociado a la aplicación.
- Las URI de redirección correspondientes.
- El flujo Authorization Code habilitado.
- PKCE con método `S256`.
- Los roles del proyecto.
- Los mapeos necesarios para que los roles estén presentes en los tokens.
- La audiencia esperada por la API.

La URI de callback utilizada por la aplicación es:

```text
https://localhost:5000/callback
```

Esta dirección debe coincidir con la configuración del cliente en Keycloak y con el valor definido en `PUBLIC_URL`.

La URL debe modificarse si la aplicación se ejecuta en otro dominio o puerto.

## Ejecución

Una vez configuradas las dependencias, las variables de entorno y los certificados necesarios, ejecutar:

```bash
python app.py
```

La aplicación utiliza las variables `APP_HOST`, `APP_PORT`, `TLS_CERT` y `TLS_KEY` para configurar el servidor de desarrollo de Flask.

La dirección de acceso dependerá de la configuración definida en `.env`.

> El servidor integrado de Flask está destinado al desarrollo. Para un despliegue de producción se requiere un servidor WSGI y una configuración TLS apropiada.

## API REST

La aplicación incluye endpoints JSON para gestionar los recursos del sistema.

| Método | Endpoint | Operación |
|---|---|---|
| GET | `/api/casos` | Consultar tickets. |
| POST | `/api/casos` | Crear un ticket. |
| GET | `/api/casos/<id>` | Consultar un ticket específico. |
| PUT | `/api/casos/<id>` | Modificar un ticket. |
| DELETE | `/api/casos/<id>` | Eliminar un ticket. |
| GET | `/api/casos/<id>/comentarios` | Consultar comentarios. |
| POST | `/api/casos/<id>/comentarios` | Crear un comentario. |
| DELETE | `/api/comentarios/<id>` | Eliminar un comentario. |
| GET | `/api/usuarios` | Consultar usuarios. |
| GET | `/api/estadisticas` | Consultar estadísticas. |
| GET | `/api/auditoria` | Consultar registros de auditoría. |
| GET | `/api/config` | Consultar configuración. |
| PUT | `/api/config` | Modificar configuración. |

Las rutas protegidas requieren una identidad autenticada y los permisos correspondientes.

La API admite autenticación mediante sesión de la aplicación o tokens Bearer válidos, según el mecanismo utilizado por la solicitud.

## Medidas de seguridad contempladas

El código incorpora diferentes mecanismos de protección:

- Validación de firmas JWT mediante claves públicas JWKS.
- Restricción del algoritmo de firma aceptado a RS256.
- Validación de claims como `iss`, `aud`, `exp`, `iat` y `sub`.
- Validación de `nonce` durante la autenticación OIDC.
- Separación entre ID tokens y access tokens.
- Autorización mediante roles y scopes.
- Denegación de acceso por defecto.
- Control de propiedad de los recursos.
- Protección CSRF para operaciones realizadas mediante sesiones.
- Cookies de sesión configuradas con `Secure`, `HttpOnly` y `SameSite`.
- Cabeceras de seguridad HTTP.
- Registro de eventos relevantes para auditoría.
- Consultas SQL parametrizadas.
- Gestión de errores sin exponer detalles internos al cliente.

Estas medidas describen mecanismos presentes en el código; su eficacia y configuración deben comprobarse mediante pruebas de seguridad.

## Base de datos

La aplicación utiliza SQLite para almacenar información relacionada con:

- Tickets y sus estados.
- Comentarios.
- Perfiles de usuarios.
- Configuración del sistema.
- Eventos de auditoría.
- Información necesaria para gestionar sesiones asociadas al proveedor de identidad.

La inicialización de las tablas se realiza mediante `store.py`.

El archivo de base de datos se configura mediante la variable `DB_PATH`.

## Consideraciones de seguridad

Este repositorio forma parte de un entorno académico y de desarrollo.

Antes de utilizarlo en un entorno productivo se deben realizar, entre otras, las siguientes verificaciones:

- Validar el flujo OIDC completo.
- Comprobar los mapeos de roles y scopes.
- Verificar la audiencia de los access tokens.
- Probar accesos autorizados y denegados.
- Evaluar el control de propiedad de los tickets.
- Revisar la configuración TLS.
- Ejecutar pruebas de seguridad sobre la aplicación y su API.
- Revisar el almacenamiento y la retención de registros.
- Configurar un servidor de aplicación apropiado para producción.

No utilizar credenciales reales ni claves privadas dentro del repositorio.

## Contexto académico

**Asignatura:** Ciberseguridad II  
**Proyecto:** Seguridad en accesos (OIDC + Directorio + RBAC)  
**Institución:** Universidad Tecnológica de Panamá

El proyecto tiene como finalidad aplicar conceptos de gestión de identidades, autenticación federada, autorización, protección de recursos y auditoría en una aplicación web.

---

## Licencia

Este proyecto fue desarrollado con fines académicos. No se ha especificado una licencia de distribución.
