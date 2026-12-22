package iam

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anthony-munozm/multipay-libs/logger"
	mpredis "github.com/anthony-munozm/multipay-libs/redis"
	"github.com/labstack/echo/v4"
	goredis "github.com/redis/go-redis/v9"
)

// ===== REVOCACIÓN DE TOKENS (marca "revocado desde") =====
//
// Una revocación no invalida un token puntual: deja una marca con un instante
// (unix seconds) por usuario (sub) o por dueño (owner_type + owner_id). Todo
// token cuyo iat sea menor o igual a la marca se rechaza con 401
// IAM_TOKEN_REVOKED. La marca vive en Redis con TTL igual a la duración
// máxima de un token: pasado ese tiempo ya no puede existir un token anterior
// válido. admin-core escribe las marcas y guarda la auditoría en base de
// datos (token_revocations), desde donde puede reconstruirlas.

const (
	// Códigos de error expuestos por el middleware.
	ErrCodeTokenRevoked               = "IAM_TOKEN_REVOKED"
	ErrCodeRevocationStoreUnavailable = "IAM_REVOCATION_STORE_UNAVAILABLE"

	revocationKeyPrefix       = "iam:revoked:"
	revocationCheckTimeout    = 500 * time.Millisecond
	revocationCheckEnabledEnv = "IAM_REVOCATION_CHECK_ENABLED"
)

// ErrRevocationStoreUnavailable indica que no se pudo consultar o escribir la marca.
var ErrRevocationStoreUnavailable = errors.New("revocation store unavailable")

// RevocationUserKey devuelve la clave Redis de la marca por usuario (sub del JWT).
func RevocationUserKey(sub string) string {
	return revocationKeyPrefix + "user:" + strings.ToLower(strings.TrimSpace(sub))
}

// RevocationOwnerKey devuelve la clave Redis de la marca por dueño.
func RevocationOwnerKey(ownerType, ownerID string) string {
	return revocationKeyPrefix + "owner:" + strings.ToLower(strings.TrimSpace(ownerType)) + ":" + strings.ToLower(strings.TrimSpace(ownerID))
}

// RevocationStore abstrae dónde viven las marcas (Redis en producción).
type RevocationStore interface {
	// GetMarks devuelve la marca (unix seconds) de cada clave; 0 si no existe.
	GetMarks(ctx context.Context, keys ...string) ([]int64, error)
	// SetMark guarda la marca si es más reciente que la actual. ttl <= 0 no escribe nada.
	SetMark(ctx context.Context, key string, revokedSince int64, ttl time.Duration) error
}

type redisRevocationStore struct{}

// setMarkScript solo mueve la marca hacia adelante: una revocación antigua
// (por ejemplo al reconstruir desde base de datos) nunca pisa una más reciente.
var setMarkScript = goredis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if cur and tonumber(cur) and tonumber(cur) >= tonumber(ARGV[1]) then
  return 0
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
return 1
`)

func (redisRevocationStore) GetMarks(ctx context.Context, keys ...string) ([]int64, error) {
	if mpredis.Rdb == nil {
		return nil, ErrRevocationStoreUnavailable
	}
	values, err := mpredis.Rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRevocationStoreUnavailable, err)
	}
	marks := make([]int64, len(keys))
	for i, v := range values {
		s, ok := v.(string)
		if !ok || s == "" {
			continue
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			continue
		}
		marks[i] = n
	}
	return marks, nil
}

func (redisRevocationStore) SetMark(ctx context.Context, key string, revokedSince int64, ttl time.Duration) error {
	if ttl <= 0 {
		return nil
	}
	if mpredis.Rdb == nil {
		return ErrRevocationStoreUnavailable
	}
	if err := setMarkScript.Run(ctx, mpredis.Rdb, []string{key}, revokedSince, ttl.Milliseconds()).Err(); err != nil && !errors.Is(err, goredis.Nil) {
		return fmt.Errorf("%w: %v", ErrRevocationStoreUnavailable, err)
	}
	return nil
}

var (
	revocationStoreMu sync.RWMutex
	revocationStore   RevocationStore = redisRevocationStore{}
)

// SetRevocationStore reemplaza el almacén de marcas (pensado para pruebas).
func SetRevocationStore(store RevocationStore) {
	revocationStoreMu.Lock()
	defer revocationStoreMu.Unlock()
	if store == nil {
		store = redisRevocationStore{}
	}
	revocationStore = store
}

func currentRevocationStore() RevocationStore {
	revocationStoreMu.RLock()
	defer revocationStoreMu.RUnlock()
	return revocationStore
}

// WriteRevocationMark escribe la marca "revocado desde" en el almacén.
// La marca expira en revokedSince + maxTokenTTL; si ese instante ya pasó no se escribe nada.
func WriteRevocationMark(ctx context.Context, key string, revokedSince time.Time, maxTokenTTL time.Duration) error {
	ttl := time.Until(revokedSince.Add(maxTokenTTL))
	return currentRevocationStore().SetMark(ctx, key, revokedSince.Unix(), ttl)
}

// IsTokenRevoked indica si un token con el iat dado quedó cubierto por una
// marca de su usuario o de su dueño. Devuelve ErrRevocationStoreUnavailable
// si no se pudo consultar.
func IsTokenRevoked(ctx context.Context, claims *IAMClaims) (bool, error) {
	if claims == nil {
		return false, nil
	}
	keys := make([]string, 0, 2)
	if strings.TrimSpace(claims.Sub) != "" {
		keys = append(keys, RevocationUserKey(claims.Sub))
	}
	if strings.TrimSpace(claims.OwnerType) != "" && strings.TrimSpace(claims.OwnerID) != "" {
		keys = append(keys, RevocationOwnerKey(claims.OwnerType, claims.OwnerID))
	}
	if len(keys) == 0 {
		return false, nil
	}

	marks, err := currentRevocationStore().GetMarks(ctx, keys...)
	if err != nil {
		return false, err
	}
	for _, mark := range marks {
		// iat en segundos: un token emitido en el mismo segundo de la revocación
		// también se rechaza (el cliente vuelve a autenticarse un segundo después).
		if mark > 0 && claims.IssuedAt <= mark {
			return true, nil
		}
	}
	return false, nil
}

// ===== POLÍTICA CON EL ALMACÉN NO DISPONIBLE =====
//
// Si no se puede consultar la marca: las consultas (GET/HEAD/OPTIONS y las
// rutas registradas como de solo lectura) siguen funcionando; el resto
// (pagos, transferencias, cambios) responde 503.

var (
	revocationFailOpenMu     sync.RWMutex
	revocationFailOpenRoutes = map[string]struct{}{}
)

// RegisterRevocationFailOpenRoute marca una ruta no-GET como consulta: si no se
// puede verificar la revocación, la request continúa en lugar de responder 503.
// path es la plantilla de ruta de Echo (c.Path()), por ejemplo
// "/api/public/v1/transactions/payments/search".
func RegisterRevocationFailOpenRoute(method, path string) {
	revocationFailOpenMu.Lock()
	defer revocationFailOpenMu.Unlock()
	revocationFailOpenRoutes[strings.ToUpper(method)+" "+path] = struct{}{}
}

func revocationFailOpen(c echo.Context) bool {
	switch c.Request().Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	revocationFailOpenMu.RLock()
	defer revocationFailOpenMu.RUnlock()
	_, ok := revocationFailOpenRoutes[strings.ToUpper(c.Request().Method)+" "+c.Path()]
	return ok
}

// GetRevocationCheckEnabled permite desactivar el chequeo (IAM_REVOCATION_CHECK_ENABLED=false).
// Por defecto está activo.
func GetRevocationCheckEnabled() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(revocationCheckEnabledEnv)))
	return v != "false" && v != "0"
}

// enforceTokenRevocation aplica el chequeo de revocación. handled=true indica
// que ya se escribió la respuesta y el middleware debe devolver err.
func enforceTokenRevocation(c echo.Context, claims *IAMClaims) (handled bool, err error) {
	if !GetRevocationCheckEnabled() || claims == nil || claims.IDP == "google_oidc" {
		return false, nil
	}

	ctx, cancel := context.WithTimeout(c.Request().Context(), revocationCheckTimeout)
	defer cancel()

	revoked, checkErr := IsTokenRevoked(ctx, claims)
	if checkErr != nil {
		if revocationFailOpen(c) {
			logger.LogInfo(fmt.Sprintf("IAM revocation check unavailable, allowing read request %s %s: %v", c.Request().Method, c.Path(), checkErr), c.Request())
			return false, nil
		}
		logger.LogInfo(fmt.Sprintf("IAM revocation check unavailable, rejecting %s %s: %v", c.Request().Method, c.Path(), checkErr), c.Request())
		return true, c.JSON(http.StatusServiceUnavailable, map[string]interface{}{
			"message": "Token revocation status could not be verified",
			"code":    ErrCodeRevocationStoreUnavailable,
		})
	}

	if revoked {
		logger.LogInfo(fmt.Sprintf("IAM token revoked sub=%s owner_type=%s owner_id=%s iat=%d", claims.Sub, claims.OwnerType, claims.OwnerID, claims.IssuedAt), c.Request())
		return true, c.JSON(http.StatusUnauthorized, map[string]interface{}{
			"message": "Token has been revoked",
			"code":    ErrCodeTokenRevoked,
		})
	}
	return false, nil
}
