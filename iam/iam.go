package iam

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/anthony-munozm/multipay-libs/errormap"
	"github.com/anthony-munozm/multipay-libs/logger"
	"github.com/anthony-munozm/multipay-libs/redis"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

// IAMClaims representa los claims IAM que se incluyen en el JWT
type IAMClaims struct {
	Sub            string   `json:"sub"`             // admin_user.id (UUID interno Multipay)
	SubjectKind    string   `json:"subject_kind"`    // "human"
	IDP            string   `json:"idp"`             // "gidp"
	IDPSub         string   `json:"idp_sub"`         // UID del usuario en GIDP
	Email          string   `json:"email,omitempty"` // email del usuario (auditoría / actor)
	UserType       string   `json:"user_type"`       // platform_admin, tenant_admin, support, auditor
	TenantID       *string  `json:"tenant_id"`       // UUID del tenant o null
	CountryCode    string   `json:"country_code"`    // ISO 3166 (ej: "CR")
	Channel        string   `json:"channel"`         // "web" (MVP)
	Roles          []string `json:"roles"`           // ROLE_PLATFORM_ADMIN, etc.
	Scopes         []string `json:"scopes"`          // admin:users:read, etc.
	Locale         string   `json:"locale"`          // "es-CR"
	IdempotencyKey string   `json:"idempotency_key"` // Key for idempotency
	OwnerType      string   `json:"owner_type"`      // "customer", "partner", "tenant", "platform"
	OwnerID        string   `json:"owner_id"`        // UUID del owner
	IssuedAt       int64    `json:"iat,omitempty"`   // iat del token original (unix seconds); base del chequeo de revocación
	ExpiresAt      int64    `json:"exp,omitempty"`   // exp del token original (unix seconds)

	// Extended fields for v2 JWT with permissions system
	Metadata map[string]interface{} `json:"-"` // Not serialized, used internally for assignments, etc.
}

// IAMContext representa el contexto IAM extraído del JWT y disponible en la request
type IAMContext struct {
	SubjectKind string   // "human"
	UserType    string   // "platform_admin", "tenant_admin", "support", "auditor"
	TenantID    string   // UUID del tenant o "" si es platform
	CountryCode string   // "CR"
	Channel     string   // "web"
	Roles       []string // ["ROLE_PLATFORM_ADMIN", ...]
	Scopes      []string // ["admin:users:read", ...]
	Locale      string   // "es-CR"
	UserID      string   // ID interno del usuario (sub del JWT)
	OwnerType   string   // "customer", "partner", "tenant", "platform"
	OwnerID     string   // owner identifier (for customer: identification number; for tenant/partner: UUID)
}

// HasScope verifica si el contexto tiene un scope específico
func (ctx *IAMContext) HasScope(scope string) bool {
	for _, s := range ctx.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// HasAnyScope verifica si el contexto tiene al menos uno de los scopes proporcionados
func (ctx *IAMContext) HasAnyScope(scopes ...string) bool {
	for _, requiredScope := range scopes {
		if ctx.HasScope(requiredScope) {
			return true
		}
	}
	return false
}

// HasRole verifica si el contexto tiene un role específico
func (ctx *IAMContext) HasRole(role string) bool {
	for _, r := range ctx.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// HasAnyRole verifica si el contexto tiene al menos uno de los roles proporcionados
func (ctx *IAMContext) HasAnyRole(roles ...string) bool {
	for _, requiredRole := range roles {
		if ctx.HasRole(requiredRole) {
			return true
		}
	}
	return false
}

// IsUserType verifica si el contexto tiene un user_type específico
func (ctx *IAMContext) IsUserType(userType string) bool {
	return ctx.UserType == userType
}

// IsAnyUserType verifica si el contexto tiene alguno de los user_types proporcionados
func (ctx *IAMContext) IsAnyUserType(userTypes ...string) bool {
	for _, ut := range userTypes {
		if ctx.IsUserType(ut) {
			return true
		}
	}
	return false
}

// IAM JWT configuration functions
func GetIAMJWTSigningKey() string {
	return os.Getenv("IAM_JWT_SIGNING_KEY")
}

func GetIAMJWTIssuer() string {
	issuer := os.Getenv("IAM_JWT_ISSUER")
	if issuer == "" {
		return "https://iam.multipay.internal"
	}
	return issuer
}

func GetIAMJWTAudience() string {
	audience := os.Getenv("IAM_JWT_AUDIENCE")
	if audience == "" {
		return "multipay-admin-apis"
	}
	return audience
}

func GetIAMJWTTTLMinutes() int {
	if ttlStr := os.Getenv("IAM_JWT_TTL_MINUTES"); ttlStr != "" {
		if parsed, err := strconv.Atoi(ttlStr); err == nil && parsed > 0 {
			return parsed
		}
	}
	return 3600 // default 60 minutes (3600 seconds / 60 = 60 minutes, but we store in minutes)
}

func GetJWTRequired() bool {
	required := os.Getenv("JWT_REQUIRED")
	if required == "" {
		return true
	}

	if required == "false" || required == "0" {
		return false
	}

	if required == "true" || required == "1" {
		return true
	}

	return true
}

func GetGoogleOIDCEnabled() bool {
	enabled := strings.TrimSpace(strings.ToLower(os.Getenv("GOOGLE_OIDC_ENABLED")))
	return enabled == "true" || enabled == "1"
}

func GetGoogleOIDCAllowedIssuers() []string {
	configured := strings.TrimSpace(os.Getenv("GOOGLE_OIDC_ALLOWED_ISSUERS"))
	if configured == "" {
		return []string{"accounts.google.com", "https://accounts.google.com"}
	}
	return parseCommaSeparated(configured)
}

func GetGoogleOIDCAllowedAudiences() []string {
	configured := strings.TrimSpace(os.Getenv("GOOGLE_OIDC_ALLOWED_AUDIENCES"))
	if configured == "" {
		// Backward compatibility: use IAM audience if Google audience is not explicitly configured.
		return []string{GetIAMJWTAudience()}
	}
	return parseCommaSeparated(configured)
}

func GetGoogleOIDCAllowedServiceAccounts() []string {
	return parseCommaSeparated(strings.TrimSpace(os.Getenv("GOOGLE_OIDC_ALLOWED_SERVICE_ACCOUNTS")))
}

func GetGoogleOIDCDefaultScopes() []string {
	return parseCommaSeparated(strings.TrimSpace(os.Getenv("GOOGLE_OIDC_DEFAULT_SCOPES")))
}

// GOOGLE_OIDC_SERVICE_ACCOUNT_SCOPES format:
// "sa1@project.iam.gserviceaccount.com=scope.a|scope.b,sa2@project.iam.gserviceaccount.com=scope.c"
func GetGoogleOIDCServiceAccountScopes() map[string][]string {
	raw := strings.TrimSpace(os.Getenv("GOOGLE_OIDC_SERVICE_ACCOUNT_SCOPES"))
	result := map[string][]string{}
	if raw == "" {
		return result
	}

	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			continue
		}
		email := strings.TrimSpace(parts[0])
		if email == "" {
			continue
		}
		scopes := []string{}
		for _, scope := range strings.Split(parts[1], "|") {
			scope = strings.TrimSpace(scope)
			if scope != "" {
				scopes = append(scopes, scope)
			}
		}
		if len(scopes) > 0 {
			result[email] = scopes
		}
	}

	return result
}

func parseCommaSeparated(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, item := range parts {
		item = strings.TrimSpace(item)
		if item != "" {
			result = append(result, item)
		}
	}
	return result
}

// Context key para IAMContext
type iamContextKey struct{}

// IAMContextKey es la clave para obtener IAMContext del contexto
var IAMContextKey = &iamContextKey{}

func peekJWTAlgAndIssuer(tokenString string) (alg, iss string) {
	parser := jwt.NewParser()
	token, _, err := parser.ParseUnverified(tokenString, jwt.MapClaims{})
	if err != nil {
		return "", ""
	}
	if rawAlg, ok := token.Header["alg"].(string); ok {
		alg = rawAlg
	}
	if claims, ok := token.Claims.(jwt.MapClaims); ok {
		if rawIss, ok := claims["iss"].(string); ok {
			iss = rawIss
		}
	}
	return alg, iss
}

// extractIAMClaimsFromRequest extrae y valida los claims IAM del JWT en el Authorization header
func extractIAMClaimsFromRequest(c echo.Context) (*IAMClaims, error) {
	fmt.Printf("IAM Auth - [internal-jwt] start path=%s\n", c.Request().URL.Path)

	tokenString, err := getBearerTokenFromRequest(c)
	if err != nil {
		fmt.Printf("IAM Auth - [internal-jwt] bearer token error: %v\n", err)
		return nil, err
	}

	tokenPreview := tokenString
	if len(tokenString) > 50 {
		tokenPreview = tokenString[:50] + "..."
	}
	fmt.Printf("IAM Auth - [internal-jwt] token preview: %s\n", tokenPreview)

	alg, iss := peekJWTAlgAndIssuer(tokenString)
	fmt.Printf("IAM Auth - [internal-jwt] unverified metadata alg=%s iss=%s\n", alg, iss)

	// Obtener signing key
	signingKey := GetIAMJWTSigningKey()
	if signingKey == "" {
		fmt.Println("IAM Auth - [internal-jwt] IAM_JWT_SIGNING_KEY not configured")
		return nil, fmt.Errorf("IAM_JWT_SIGNING_KEY not configured")
	}
	fmt.Println("IAM Auth - [internal-jwt] signing key configured, parsing as HS256")

	// Parsear y validar el token
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			fmt.Printf("IAM Auth - [internal-jwt] keyfunc rejected alg=%v (expected HS256)\n", token.Header["alg"])
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		fmt.Println("IAM Auth - [internal-jwt] keyfunc accepted HS256")
		return []byte(signingKey), nil
	})

	if err != nil {
		fmt.Printf("IAM Auth - [internal-jwt] parse failed: %v\n", err)
		return nil, fmt.Errorf("failed to parse token: %w", err)
	}

	if !token.Valid {
		fmt.Println("IAM Auth - [internal-jwt] token.Valid=false")
		return nil, fmt.Errorf("invalid token")
	}
	fmt.Println("IAM Auth - [internal-jwt] token parsed and valid")

	// Extraer claims
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Log de todos los claims raw del token
	fmt.Println("=== JWT CLAIMS RAW ===")
	for key, value := range claims {
		fmt.Printf("%s: %v\n", key, value)
	}
	fmt.Println("=======================")

	// Validar issuer (iss)
	expectedIssuer := GetIAMJWTIssuer()
	if issuer, ok := claims["iss"].(string); ok {
		if issuer != expectedIssuer {
			fmt.Printf("IAM Auth - [internal-jwt] invalid issuer expected=%s got=%s\n", expectedIssuer, issuer)
			return nil, fmt.Errorf("IAM_INVALID_ISSUER: expected %s, got %s", expectedIssuer, issuer)
		}
		fmt.Printf("IAM Auth - [internal-jwt] issuer ok: %s\n", issuer)
	} else {
		fmt.Println("IAM Auth - [internal-jwt] missing issuer claim")
		return nil, fmt.Errorf("IAM_INVALID_ISSUER: missing issuer (iss) claim")
	}

	// Validar audience (aud)
	expectedAudience := GetIAMJWTAudience()
	if audience, ok := claims["aud"].(string); ok {
		if audience != expectedAudience {
			fmt.Printf("IAM Auth - [internal-jwt] invalid audience expected=%s got=%s\n", expectedAudience, audience)
			return nil, fmt.Errorf("IAM_INVALID_AUDIENCE: expected %s, got %s", expectedAudience, audience)
		}
		fmt.Printf("IAM Auth - [internal-jwt] audience ok: %s\n", audience)
	} else {
		fmt.Println("IAM Auth - [internal-jwt] missing audience claim")
		return nil, fmt.Errorf("IAM_INVALID_AUDIENCE: missing audience (aud) claim")
	}

	// Construir IAMClaims
	iamClaims := &IAMClaims{}

	if sub, ok := claims["sub"].(string); ok {
		iamClaims.Sub = sub
	}

	if subjectKind, ok := claims["subject_kind"].(string); ok {
		iamClaims.SubjectKind = subjectKind
	}

	if idp, ok := claims["idp"].(string); ok {
		iamClaims.IDP = idp
	}

	if idpSub, ok := claims["idp_sub"].(string); ok {
		iamClaims.IDPSub = idpSub
	}

	if email, ok := claims["email"].(string); ok {
		iamClaims.Email = email
	}

	if userType, ok := claims["user_type"].(string); ok {
		iamClaims.UserType = userType
	}

	if countryCode, ok := claims["country_code"].(string); ok {
		iamClaims.CountryCode = countryCode
	}

	if channel, ok := claims["channel"].(string); ok {
		iamClaims.Channel = channel
	}

	if locale, ok := claims["locale"].(string); ok {
		iamClaims.Locale = locale
	}

	if roles, ok := claims["roles"].([]interface{}); ok {
		iamClaims.Roles = make([]string, len(roles))
		for i, r := range roles {
			if role, ok := r.(string); ok {
				iamClaims.Roles[i] = role
			}
		}
	}

	if scopes, ok := claims["scopes"].([]interface{}); ok {
		iamClaims.Scopes = make([]string, len(scopes))
		for i, s := range scopes {
			if scope, ok := s.(string); ok {
				iamClaims.Scopes[i] = scope
			}
		}
	}

	// tenant_id puede ser string o null
	if tenantID, ok := claims["tenant_id"].(string); ok && tenantID != "" {
		iamClaims.TenantID = &tenantID
	}

	if idempotencyKey, ok := claims["idempotency_key"].(string); ok {
		iamClaims.IdempotencyKey = idempotencyKey
	}

	if ownerID, ok := claims["owner_id"].(string); ok {
		iamClaims.OwnerID = ownerID
	}

	if ownerType, ok := claims["owner_type"].(string); ok {
		iamClaims.OwnerType = ownerType
	}

	if iat, err := claims.GetIssuedAt(); err == nil && iat != nil {
		iamClaims.IssuedAt = iat.Unix()
	}
	if exp, err := claims.GetExpirationTime(); err == nil && exp != nil {
		iamClaims.ExpiresAt = exp.Unix()
	}

	// Log detallado de todos los claims extraídos del token
	fmt.Println("=== IAM TOKEN CLAIMS EXTRAÍDOS ===")
	fmt.Printf("Sub: %s\n", iamClaims.Sub)
	fmt.Printf("SubjectKind: %s\n", iamClaims.SubjectKind)
	fmt.Printf("IDP: %s\n", iamClaims.IDP)
	fmt.Printf("IDPSub: %s\n", iamClaims.IDPSub)
	fmt.Printf("Email: %s\n", iamClaims.Email)
	fmt.Printf("UserType: %s\n", iamClaims.UserType)
	fmt.Printf("CountryCode: %s\n", iamClaims.CountryCode)
	fmt.Printf("Channel: %s\n", iamClaims.Channel)
	fmt.Printf("Locale: %s\n", iamClaims.Locale)
	fmt.Printf("Roles: %v\n", iamClaims.Roles)
	fmt.Printf("Scopes: %v\n", iamClaims.Scopes)
	fmt.Printf("TenantID: %v\n", iamClaims.TenantID)
	fmt.Printf("IdempotencyKey: %s\n", iamClaims.IdempotencyKey)
	fmt.Printf("OwnerType: %s\n", iamClaims.OwnerType)
	fmt.Printf("OwnerID: %s\n", iamClaims.OwnerID)
	fmt.Println("===================================")
	fmt.Printf("IAM Auth - [internal-jwt] success sub=%s subjectKind=%s\n", iamClaims.Sub, iamClaims.SubjectKind)

	return iamClaims, nil
}

func getBearerTokenFromRequest(c echo.Context) (string, error) {
	authHeader := c.Request().Header.Get("Authorization")
	if authHeader == "" {
		fmt.Println("IAM Auth - Authorization header missing", "url", c.Request().URL.Path)
		return "", fmt.Errorf("authorization header missing")
	}

	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || parts[0] != "Bearer" {
		fmt.Println("IAM Auth - Invalid authorization header format", "header", authHeader[:min(50, len(authHeader))]+"...")
		return "", fmt.Errorf("invalid authorization header format")
	}

	return parts[1], nil
}

type googleOIDCCertsCache struct {
	mu        sync.RWMutex
	keys      map[string]interface{}
	expiresAt time.Time
}

var googleCertsCache = &googleOIDCCertsCache{}

func extractGoogleServiceClaimsFromRequest(c echo.Context) (*IAMClaims, error) {
	fmt.Printf("IAM Auth - [google-oidc] start path=%s\n", c.Request().URL.Path)

	if !GetGoogleOIDCEnabled() {
		fmt.Println("IAM Auth - [google-oidc] GOOGLE_OIDC_ENABLED is false, aborting")
		return nil, errors.New("google oidc disabled")
	}
	fmt.Println("IAM Auth - [google-oidc] GOOGLE_OIDC_ENABLED=true")

	tokenString, err := getBearerTokenFromRequest(c)
	if err != nil {
		fmt.Printf("IAM Auth - [google-oidc] bearer token error: %v\n", err)
		return nil, err
	}

	alg, iss := peekJWTAlgAndIssuer(tokenString)
	fmt.Printf("IAM Auth - [google-oidc] unverified metadata alg=%s iss=%s\n", alg, iss)

	fmt.Println("IAM Auth - [google-oidc] parsing token with googleOIDCKeyFunc")
	token, err := jwt.Parse(tokenString, googleOIDCKeyFunc)
	if err != nil {
		fmt.Printf("IAM Auth - [google-oidc] parse failed: %v\n", err)
		return nil, fmt.Errorf("failed to parse google oidc token: %w", err)
	}
	if !token.Valid {
		fmt.Println("IAM Auth - [google-oidc] token.Valid=false")
		return nil, fmt.Errorf("invalid google oidc token")
	}
	fmt.Println("IAM Auth - [google-oidc] token parsed and valid")

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		fmt.Println("IAM Auth - [google-oidc] claims are not MapClaims")
		return nil, fmt.Errorf("invalid google oidc claims")
	}

	fmt.Printf("IAM Auth - [google-oidc] validating claims iss=%s aud=%v email=%s\n",
		extractStringClaim(claims, "iss"),
		claims["aud"],
		extractStringClaim(claims, "email"))

	if err := validateGoogleOIDCClaims(claims); err != nil {
		fmt.Printf("IAM Auth - [google-oidc] claim validation failed: %v\n", err)
		return nil, err
	}
	fmt.Println("IAM Auth - [google-oidc] claim validation ok")

	serviceAccount := extractStringClaim(claims, "email")
	if serviceAccount == "" {
		fmt.Println("IAM Auth - [google-oidc] missing email claim")
		return nil, fmt.Errorf("google oidc token missing email claim")
	}

	allowedServiceAccounts := GetGoogleOIDCAllowedServiceAccounts()
	fmt.Printf("IAM Auth - [google-oidc] allowed service accounts configured: %d\n", len(allowedServiceAccounts))
	if len(allowedServiceAccounts) > 0 && !slices.Contains(allowedServiceAccounts, serviceAccount) {
		fmt.Printf("IAM Auth - [google-oidc] service account not allowed: %s\n", serviceAccount)
		return nil, fmt.Errorf("google oidc service account not allowed: %s", serviceAccount)
	}
	fmt.Printf("IAM Auth - [google-oidc] service account ok: %s\n", serviceAccount)

	serviceScopesByAccount := GetGoogleOIDCServiceAccountScopes()
	scopes := serviceScopesByAccount[serviceAccount]
	if len(scopes) == 0 {
		scopes = GetGoogleOIDCDefaultScopes()
	}

	subject := extractStringClaim(claims, "sub")
	if subject == "" {
		subject = serviceAccount
	}

	iamClaims := &IAMClaims{
		Sub:         subject,
		SubjectKind: "service",
		IDP:         "google_oidc",
		IDPSub:      serviceAccount,
		UserType:    "service_account",
		Channel:     "gcp",
		Roles:       []string{"ROLE_SERVICE_ACCOUNT"},
		Scopes:      scopes,
		Locale:      "en-US",
		OwnerType:   "platform",
		OwnerID:     serviceAccount,
	}

	fmt.Printf("IAM Auth - [google-oidc] success sub=%s scopes=%v\n", iamClaims.Sub, iamClaims.Scopes)
	return iamClaims, nil
}

func validateGoogleOIDCClaims(claims jwt.MapClaims) error {
	issuer := extractStringClaim(claims, "iss")
	if issuer == "" {
		fmt.Println("IAM Auth - [google-oidc] validate: missing iss")
		return fmt.Errorf("google oidc missing issuer (iss)")
	}

	allowedIssuers := GetGoogleOIDCAllowedIssuers()
	fmt.Printf("IAM Auth - [google-oidc] validate: iss=%s allowedIssuers=%v\n", issuer, allowedIssuers)
	if len(allowedIssuers) > 0 && !slices.Contains(allowedIssuers, issuer) {
		fmt.Printf("IAM Auth - [google-oidc] validate: issuer rejected\n")
		return fmt.Errorf("google oidc invalid issuer: %s", issuer)
	}

	audiences := extractAudienceClaims(claims)
	if len(audiences) == 0 {
		fmt.Println("IAM Auth - [google-oidc] validate: missing aud")
		return fmt.Errorf("google oidc missing audience (aud)")
	}
	allowedAudiences := GetGoogleOIDCAllowedAudiences()
	fmt.Printf("IAM Auth - [google-oidc] validate: tokenAudiences=%v allowedAudiences=%v\n", audiences, allowedAudiences)
	if len(allowedAudiences) == 0 {
		fmt.Println("IAM Auth - [google-oidc] validate: allowed audiences not configured")
		return fmt.Errorf("google oidc allowed audiences not configured")
	}

	matchesAudience := false
	for _, aud := range audiences {
		if slices.Contains(allowedAudiences, aud) {
			matchesAudience = true
			fmt.Printf("IAM Auth - [google-oidc] validate: audience matched %s\n", aud)
			break
		}
	}
	if !matchesAudience {
		fmt.Printf("IAM Auth - [google-oidc] validate: no audience match\n")
		return fmt.Errorf("google oidc invalid audience: %v", audiences)
	}

	fmt.Println("IAM Auth - [google-oidc] validate: all checks passed")
	return nil
}

func extractAudienceClaims(claims jwt.MapClaims) []string {
	rawAud, ok := claims["aud"]
	if !ok {
		return nil
	}

	switch typed := rawAud.(type) {
	case string:
		if typed == "" {
			return nil
		}
		return []string{typed}
	case []interface{}:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			if aud, ok := item.(string); ok && aud != "" {
				result = append(result, aud)
			}
		}
		return result
	default:
		return nil
	}
}

func extractStringClaim(claims jwt.MapClaims, key string) string {
	value, ok := claims[key]
	if !ok {
		return ""
	}
	asString, ok := value.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(asString)
}

func googleOIDCKeyFunc(token *jwt.Token) (interface{}, error) {
	if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
		fmt.Printf("IAM Auth - [google-oidc] keyfunc rejected alg=%v (expected RSA)\n", token.Header["alg"])
		return nil, fmt.Errorf("unexpected signing method for google oidc: %v", token.Header["alg"])
	}

	kid, _ := token.Header["kid"].(string)
	if kid == "" {
		fmt.Println("IAM Auth - [google-oidc] keyfunc: missing kid header")
		return nil, fmt.Errorf("google oidc token missing kid header")
	}
	fmt.Printf("IAM Auth - [google-oidc] keyfunc: resolving public key for kid=%s\n", kid)

	key, err := getGoogleOIDCPublicKey(kid)
	if err != nil {
		fmt.Printf("IAM Auth - [google-oidc] keyfunc: public key error: %v\n", err)
		return nil, err
	}

	fmt.Println("IAM Auth - [google-oidc] keyfunc: public key resolved")
	return key, nil
}

func getGoogleOIDCPublicKey(kid string) (interface{}, error) {
	googleCertsCache.mu.RLock()
	if time.Now().Before(googleCertsCache.expiresAt) {
		if key, ok := googleCertsCache.keys[kid]; ok {
			googleCertsCache.mu.RUnlock()
			fmt.Printf("IAM Auth - [google-oidc] certs cache hit for kid=%s\n", kid)
			return key, nil
		}
	}
	googleCertsCache.mu.RUnlock()

	fmt.Printf("IAM Auth - [google-oidc] certs cache miss for kid=%s, refreshing\n", kid)
	if err := refreshGoogleOIDCPublicKeys(); err != nil {
		fmt.Printf("IAM Auth - [google-oidc] certs refresh failed: %v\n", err)
		return nil, err
	}

	googleCertsCache.mu.RLock()
	defer googleCertsCache.mu.RUnlock()
	key, ok := googleCertsCache.keys[kid]
	if !ok {
		fmt.Printf("IAM Auth - [google-oidc] kid=%s not found after refresh, cached kids=%d\n", kid, len(googleCertsCache.keys))
		return nil, fmt.Errorf("google oidc public key not found for kid: %s", kid)
	}
	fmt.Printf("IAM Auth - [google-oidc] kid=%s found after refresh\n", kid)
	return key, nil
}

func refreshGoogleOIDCPublicKeys() error {
	googleCertsCache.mu.Lock()
	defer googleCertsCache.mu.Unlock()

	// Avoid duplicate refresh if another goroutine already updated keys.
	if time.Now().Before(googleCertsCache.expiresAt) && len(googleCertsCache.keys) > 0 {
		fmt.Println("IAM Auth - [google-oidc] certs refresh skipped, cache still valid")
		return nil
	}

	fmt.Println("IAM Auth - [google-oidc] fetching certs from googleapis.com/oauth2/v1/certs")
	req, err := http.NewRequest(http.MethodGet, "https://www.googleapis.com/oauth2/v1/certs", nil)
	if err != nil {
		return fmt.Errorf("failed to build google certs request: %w", err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Printf("IAM Auth - [google-oidc] certs fetch network error: %v\n", err)
		return fmt.Errorf("failed to fetch google oidc certs: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		fmt.Printf("IAM Auth - [google-oidc] certs fetch bad status: %d\n", res.StatusCode)
		return fmt.Errorf("google oidc certs endpoint returned status: %d", res.StatusCode)
	}

	var certs map[string]string
	if err := json.NewDecoder(res.Body).Decode(&certs); err != nil {
		return fmt.Errorf("failed to decode google certs response: %w", err)
	}

	parsedKeys := map[string]interface{}{}
	for certKid, certPEM := range certs {
		block, _ := pem.Decode([]byte(certPEM))
		if block == nil {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		parsedKeys[certKid] = cert.PublicKey
	}
	if len(parsedKeys) == 0 {
		fmt.Println("IAM Auth - [google-oidc] certs refresh: no valid keys parsed")
		return fmt.Errorf("no valid google oidc certs parsed")
	}

	googleCertsCache.keys = parsedKeys
	googleCertsCache.expiresAt = parseCacheControlMaxAge(res.Header.Get("Cache-Control"))
	fmt.Printf("IAM Auth - [google-oidc] certs refresh ok, loaded %d keys, expiresAt=%s\n",
		len(parsedKeys), googleCertsCache.expiresAt.Format(time.RFC3339))
	return nil
}

func parseCacheControlMaxAge(cacheControl string) time.Time {
	for _, directive := range strings.Split(cacheControl, ",") {
		directive = strings.TrimSpace(directive)
		if !strings.HasPrefix(strings.ToLower(directive), "max-age=") {
			continue
		}
		maxAgeValue := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(directive), "max-age="))
		seconds, err := strconv.Atoi(maxAgeValue)
		if err != nil || seconds <= 0 {
			continue
		}
		return time.Now().Add(time.Duration(seconds) * time.Second)
	}

	return time.Now().Add(5 * time.Minute)
}

// buildIAMContext construye IAMContext desde IAMClaims
func buildIAMContext(claims *IAMClaims) *IAMContext {
	ctx := &IAMContext{
		SubjectKind: claims.SubjectKind,
		UserType:    claims.UserType,
		CountryCode: claims.CountryCode,
		Channel:     claims.Channel,
		Roles:       claims.Roles,
		Scopes:      claims.Scopes,
		Locale:      claims.Locale,
		UserID:      claims.Sub,
	}

	if claims.TenantID != nil {
		ctx.TenantID = *claims.TenantID
	}
	// Map owner fields into context for quick access
	ctx.OwnerType = claims.OwnerType
	ctx.OwnerID = claims.OwnerID

	return ctx
}

// validateIAMContext valida que el IAMContext tenga los campos mínimos requeridos
func validateIAMContext(ctx *IAMContext) error {
	if ctx.SubjectKind != "human" {
		return fmt.Errorf("subject_kind must be 'human'")
	}

	if ctx.CountryCode == "" {
		return fmt.Errorf("country_code is required")
	}

	// tenant_id puede estar vacío para platform_admin
	// roles y scopes pueden estar vacíos, pero es raro para admin-core
	if len(ctx.Roles) == 0 {
		logger.LogInfo("Warning: IAMContext has no roles", nil)
	}

	if len(ctx.Scopes) == 0 {
		logger.LogInfo("Warning: IAMContext has no scopes", nil)
	}

	return nil
}

// reissueJWTWithIdempotencyKey re-issues a JWT with an updated idempotency key
func reissueJWTWithIdempotencyKey(originalClaims *IAMClaims, idempotencyKey string) (string, error) {
	// Obtener configuración
	issuer := GetIAMJWTIssuer()
	audience := GetIAMJWTAudience()
	ttlMinutes := GetIAMJWTTTLMinutes()
	signingKey := GetIAMJWTSigningKey()
	if signingKey == "" {
		return "", fmt.Errorf("IAM_JWT_SIGNING_KEY not configured")
	}

	// Conservar iat y exp del token original: el token re-emitido viaja a otros
	// servicios y no debe esquivar una revocación (iat) ni extender la vida del token (exp).
	issuedAt := time.Now().Unix()
	if originalClaims.IssuedAt > 0 {
		issuedAt = originalClaims.IssuedAt
	}
	expiresAt := time.Now().Add(time.Duration(ttlMinutes) * time.Minute).Unix()
	if originalClaims.ExpiresAt > 0 {
		expiresAt = originalClaims.ExpiresAt
	}

	// Crear claims JWT con el idempotency key actualizado
	jwtClaims := jwt.MapClaims{
		"sub":             originalClaims.Sub,
		"subject_kind":    originalClaims.SubjectKind,
		"idp":             originalClaims.IDP,
		"idp_sub":         originalClaims.IDPSub,
		"user_type":       originalClaims.UserType,
		"country_code":    originalClaims.CountryCode,
		"channel":         originalClaims.Channel,
		"roles":           originalClaims.Roles,
		"scopes":          originalClaims.Scopes,
		"locale":          originalClaims.Locale,
		"iss":             issuer,
		"aud":             audience,
		"iat":             issuedAt,
		"exp":             expiresAt,
		"idempotency_key": idempotencyKey,
	}

	if originalClaims.Email != "" {
		jwtClaims["email"] = originalClaims.Email
	}

	if originalClaims.TenantID != nil {
		jwtClaims["tenant_id"] = *originalClaims.TenantID
	}

	if originalClaims.OwnerType != "" {
		jwtClaims["owner_type"] = originalClaims.OwnerType
	}
	if originalClaims.OwnerID != "" {
		jwtClaims["owner_id"] = originalClaims.OwnerID
	}

	// Crear y firmar el nuevo token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwtClaims)
	tokenString, err := token.SignedString([]byte(signingKey))
	if err != nil {
		return "", fmt.Errorf("failed to sign token: %w", err)
	}

	return tokenString, nil
}

// IAMAuthMiddleware es el middleware de autorización IAM
func IAMAuthMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		fmt.Printf("IAM Auth - [middleware] enter path=%s method=%s\n", c.Request().URL.Path, c.Request().Method)

		logger.LogInfo(fmt.Sprintf("URL Path: %s", c.Request().URL.Path), c.Request())

		excludeJWTPaths := []string{
			"/api/accounting/healthz",
			"/api/admin/healthz",
			"/api/admin/iam/auth/login",
			"/api/admin/iam/token/exchange/users",
			"/api/customer/healthz",
			"/api/issuer/healthz",
			"/api/transaction/healthz",
			"/api/admin/iam/auth/request-set-password",
			"/adaptersinpe/healthz",
			"/api/admin/settings/redis/build",
		}

		iamCtx := &IAMContext{}

		jwtRequired := GetJWTRequired()
		pathExcluded := slices.Contains(excludeJWTPaths, c.Request().URL.Path)
		bypassByIP := shouldBypassRequirePermDBByIP(c)
		fmt.Printf("IAM Auth - [middleware] jwtRequired=%v pathExcluded=%v bypassByIP=%v\n", jwtRequired, pathExcluded, bypassByIP)

		if !pathExcluded && jwtRequired && !bypassByIP {
			fmt.Println("IAM Auth - [middleware] auth required, starting token extraction")

			currentIdempotencyKey := c.Request().Header.Get("Idempotency-Key")

			// Extraer y validar claims del JWT
			claims, err := extractIAMClaimsFromRequest(c)
			if err != nil {
				fmt.Printf("IAM Auth - [middleware] internal JWT failed: %v\n", err)
				fmt.Println("IAM Auth - [middleware] trying Google OIDC fallback")
				logger.LogInfo(fmt.Sprintf("IAM auth failed with internal JWT, trying Google OIDC fallback: %v", err), c.Request())

				googleClaims, googleErr := extractGoogleServiceClaimsFromRequest(c)
				if googleErr != nil {
					fmt.Printf("IAM Auth - [middleware] Google OIDC fallback failed: %v\n", googleErr)
					logger.LogInfo(fmt.Sprintf("IAM auth failed: internal JWT and Google OIDC fallback failed: %v", googleErr), c.Request())

					// Determinar código de error específico basado en el mensaje
					errorCode := "IAM_INVALID_TOKEN_EXTRACT"
					errorMsg := err.Error()
					if strings.Contains(errorMsg, "IAM_INVALID_ISSUER") {
						errorCode = "IAM_INVALID_ISSUER"
						errorMsg = strings.TrimPrefix(errorMsg, "IAM_INVALID_ISSUER: ")
					} else if strings.Contains(errorMsg, "IAM_INVALID_AUDIENCE") {
						errorCode = "IAM_INVALID_AUDIENCE"
						errorMsg = strings.TrimPrefix(errorMsg, "IAM_INVALID_AUDIENCE: ")
					}

					fmt.Printf("IAM Auth - [middleware] returning 401 code=%s msg=%s\n", errorCode, errorMsg)
					return c.JSON(http.StatusUnauthorized, map[string]interface{}{
						"message": errormap.GenerateErrorMessage(errorCode, errorMsg),
						"code":    errorCode,
					})
				}

				fmt.Println("IAM Auth - [middleware] Google OIDC fallback succeeded")
				claims = googleClaims
			} else {
				fmt.Println("IAM Auth - [middleware] internal JWT succeeded")
			}

			// Revocación: el iat del token debe ser posterior a la marca de su usuario y de su dueño.
			if handled, revErr := enforceTokenRevocation(c, claims); handled {
				return revErr
			}

			var validateJWT = true

			// Construir IAMContext
			iamCtx = buildIAMContext(claims)

			// También guardar IAMClaims en el contexto de Echo para compatibilidad
			c.Set("iam_claims", claims)

			if claims.SubjectKind == "human" && (claims.IdempotencyKey == "" || currentIdempotencyKey != claims.IdempotencyKey) {
				newToken, err := reissueJWTWithIdempotencyKey(claims, currentIdempotencyKey)
				if err != nil {
					logger.LogInfo(fmt.Sprintf("Failed to re-issue JWT with idempotency key: %v", err), c.Request())
					return c.JSON(http.StatusInternalServerError, map[string]interface{}{
						"message": errormap.GenerateErrorMessage("IAM_JWT_ISSUE_ERROR", err.Error()),
						"code":    "IAM_JWT_ISSUE_ERROR",
					})
				}
				c.Request().Header.Set("Authorization", "Bearer "+newToken)
				claims.IdempotencyKey = currentIdempotencyKey
				c.Request().Header.Set("Idempotency-Key", currentIdempotencyKey)
			} else if claims.SubjectKind == "human" && currentIdempotencyKey == claims.IdempotencyKey {
				validateJWT = false
			}

			logger.LogInfo(fmt.Sprintf("validateJWT: %v", validateJWT), c.Request())
			logger.LogInfo(fmt.Sprintf("jwtRequired: %v", jwtRequired), c.Request())
			logger.LogInfo(fmt.Sprintf("currentIdempotencyKey: %s", currentIdempotencyKey), c.Request())
			logger.LogInfo(fmt.Sprintf("claims.IdempotencyKey: %s", claims.IdempotencyKey), c.Request())

			if validateJWT {

				// Validar campos mínimos
				if claims.SubjectKind == "human" {
					if err := validateIAMContext(iamCtx); err != nil {
						logger.LogInfo(fmt.Sprintf("IAM context validation failed: %v", err), c.Request())
						return c.JSON(http.StatusUnauthorized, map[string]interface{}{
							"message": errormap.GenerateErrorMessage("IAM_INVALID_TOKEN_VALIDATE", err.Error()),
							"code":    "IAM_INVALID_TOKEN_VALIDATE",
						})
					}
				}

			}

		} else {
			fmt.Println("IAM Auth - [middleware] auth skipped (excluded path, jwt not required, or IP bypass)")
		}

		// Agregar IAMContext al contexto de la request
		fmt.Println("IAM Auth - [middleware] setting IAM context, calling next handler")
		ctx := context.WithValue(c.Request().Context(), IAMContextKey, iamCtx)
		c.SetRequest(c.Request().WithContext(ctx))

		return next(c)
	}
}

// GetIAMContext obtiene el IAMContext del contexto de la request
func GetIAMContext(c echo.Context) (*IAMContext, error) {
	iamCtx, ok := c.Request().Context().Value(IAMContextKey).(*IAMContext)
	if !ok || iamCtx == nil {
		return nil, fmt.Errorf("IAM context not found in request context")
	}
	return iamCtx, nil
}

// RequireScope verifica que el contexto tenga un scope específico
func RequireScope(scope string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_INVALID_TOKEN_SCOPE", err.Error()),
					"code":    "IAM_INVALID_TOKEN_SCOPE",
				})
			}

			if !iamCtx.HasScope(scope) {
				logAuthorizationDenied(c, "MISSING_REQUIRED_SCOPE", fmt.Sprintf("Required scope: %s", scope))
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_MISSING_SCOPE", fmt.Sprintf("Required scope: %s", scope)),
					"code":    "IAM_MISSING_SCOPE",
				})
			}

			return next(c)
		}
	}
}

// RequireAnyScope verifica que el contexto tenga al menos uno de los scopes proporcionados
func RequireAnyScope(scopes ...string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_INVALID_TOKEN_ANY_SCOPE", err.Error()),
					"code":    "IAM_INVALID_TOKEN_ANY_SCOPE",
				})
			}

			if !iamCtx.HasAnyScope(scopes...) {
				logAuthorizationDenied(c, "MISSING_REQUIRED_SCOPE", fmt.Sprintf("Required one of scopes: %v", scopes))
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_MISSING_SCOPE", fmt.Sprintf("Required one of scopes: %v", scopes)),
					"code":    "IAM_MISSING_ANY_SCOPE",
				})
			}

			return next(c)
		}
	}
}

// RequireUserType verifica que el contexto tenga un user_type específico
func RequireUserType(userType string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_INVALID_TOKEN_USER_TYPE", err.Error()),
					"code":    "IAM_INVALID_TOKEN_USER_TYPE",
				})
			}

			if !iamCtx.IsUserType(userType) {
				logAuthorizationDenied(c, "USER_TYPE_NOT_ALLOWED", fmt.Sprintf("Required user_type: %s", userType))
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_USER_TYPE_NOT_ALLOWED", fmt.Sprintf("Required user_type: %s", userType)),
					"code":    "IAM_USER_TYPE_NOT_ALLOWED",
				})
			}

			return next(c)
		}
	}
}

// RequireAnyUserType verifica que el contexto tenga alguno de los user_types proporcionados
func RequireAnyUserType(userTypes ...string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_INVALID_TOKEN_ANY_USER_TYPE", err.Error()),
					"code":    "IAM_INVALID_TOKEN_ANY_USER_TYPE",
				})
			}

			if !iamCtx.IsAnyUserType(userTypes...) {
				logAuthorizationDenied(c, "USER_TYPE_NOT_ALLOWED", fmt.Sprintf("Required one of user_types: %v", userTypes))
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"message": errormap.GenerateErrorMessage("IAM_USER_TYPE_NOT_ALLOWED", fmt.Sprintf("Required one of user_types: %v", userTypes)),
					"code":    "IAM_USER_TYPE_NOT_ALLOWED",
				})
			}

			return next(c)
		}
	}
}

// logAuthorizationDenied registra un intento de acceso denegado
func logAuthorizationDenied(c echo.Context, reason, details string) {
	iamCtx, err := GetIAMContext(c)
	if err != nil {
		logger.LogInfo(fmt.Sprintf("Authorization denied - %s: %s | Endpoint: %s %s", reason, details, c.Request().Method, c.Request().URL.Path), c.Request())
		return
	}

	logger.LogInfo(fmt.Sprintf("Authorization denied - %s: %s | SubjectKind: %s | UserType: %s | Roles: %v | Scopes: %v | TenantID: %s | CountryCode: %s | Endpoint: %s %s",
		reason, details, iamCtx.SubjectKind, iamCtx.UserType, iamCtx.Roles, iamCtx.Scopes, iamCtx.TenantID, iamCtx.CountryCode, c.Request().Method, c.Request().URL.Path), c.Request())
}

// ===== NUEVO SISTEMA DE PERMISOS (JWT v2) =====

// RequirePerm valida que el usuario tenga el permiso requerido
func RequirePerm(requiredPerm string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "IAM claims not found in context",
					},
				})
			}

			// Verificar si tiene el permiso requerido
			if !iamCtx.HasScope(requiredPerm) {
				// Platform admin tiene todos los permisos
				if iamCtx.UserType != "platform_admin" {
					logAuthorizationDenied(c, "INSUFFICIENT_PERMISSIONS", fmt.Sprintf("Required permission: %s", requiredPerm))
					return c.JSON(http.StatusForbidden, map[string]interface{}{
						"success": false,
						"error": map[string]interface{}{
							"code":    "AUTHORIZATION_FAILED",
							"message": "Insufficient permissions",
							"detail":  "Required permission: " + requiredPerm,
						},
					})
				}
			}

			return next(c)
		}
	}
}

// RequirePermWithService valida permisos usando un servicio que consulta BD
func RequirePermWithService(permService PermissionService, requiredPerm string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "IAM claims not found in context",
					},
				})
			}

			// Verificar si el permiso es sensible consultando el servicio
			isSensitive, err := permService.IsPermissionSensitive(c.Request().Context(), requiredPerm)
			if err != nil {
				// Si no puede verificar, asumir no sensible y continuar
				isSensitive = false
			}

			if isSensitive {
				// Permitir platform_admin, treasury_approver o tenant_admin para operaciones sensibles
				if iamCtx.UserType != "platform_admin" && iamCtx.UserType != "treasury_approver" && iamCtx.UserType != "tenant_admin" {
					logAuthorizationDenied(c, "INSUFFICIENT_PERMISSIONS_FOR_SENSITIVE", fmt.Sprintf("Required permission: %s", requiredPerm))
					return c.JSON(http.StatusForbidden, map[string]interface{}{
						"success": false,
						"error": map[string]interface{}{
							"code":    "AUTHORIZATION_FAILED",
							"message": "Insufficient permissions for sensitive operation",
							"detail":  "This operation requires platform_admin, treasury_approver or tenant_admin role",
						},
					})
				}
			}

			// Verificar si tiene el permiso requerido
			if !iamCtx.HasScope(requiredPerm) {
				// Platform admin tiene todos los permisos
				if iamCtx.UserType != "platform_admin" {
					logAuthorizationDenied(c, "INSUFFICIENT_PERMISSIONS", fmt.Sprintf("Required permission: %s", requiredPerm))
					return c.JSON(http.StatusForbidden, map[string]interface{}{
						"success": false,
						"error": map[string]interface{}{
							"code":    "AUTHORIZATION_FAILED",
							"message": "Insufficient permissions",
							"detail":  "Required permission: " + requiredPerm,
						},
					})
				}
			}

			return next(c)
		}
	}
}

// RequireAnyPerm valida que el usuario tenga al menos uno de los permisos requeridos
func RequireAnyPerm(requiredPerms ...string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "IAM claims not found in context",
					},
				})
			}

			// Platform admin tiene todos los permisos
			if iamCtx.UserType == "platform_admin" {
				return next(c)
			}

			// Verificar si tiene al menos uno de los permisos requeridos
			for _, requiredPerm := range requiredPerms {
				if iamCtx.HasScope(requiredPerm) {
					// Para esta versión básica, no verificamos permisos sensibles
					// Usar RequireAnyPermWithService para validación completa
					return next(c)
				}
			}

			logAuthorizationDenied(c, "INSUFFICIENT_PERMISSIONS", fmt.Sprintf("Required one of: %v", requiredPerms))
			return c.JSON(http.StatusForbidden, map[string]interface{}{
				"success": false,
				"error": map[string]interface{}{
					"code":    "AUTHORIZATION_FAILED",
					"message": "Insufficient permissions",
					"detail":  "Required one of: " + strings.Join(requiredPerms, ", "),
				},
			})
		}
	}
}

// RequireAnyPermWithService valida permisos múltiples usando servicio BD
func RequireAnyPermWithService(permService PermissionService, requiredPerms ...string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			iamCtx, err := GetIAMContext(c)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "IAM claims not found in context",
					},
				})
			}

			// Platform admin tiene todos los permisos
			if iamCtx.UserType == "platform_admin" {
				return next(c)
			}

			// Verificar si tiene al menos uno de los permisos requeridos
			for _, requiredPerm := range requiredPerms {
				if iamCtx.HasScope(requiredPerm) {
					// Verificar si es sensible consultando el servicio
					isSensitive, err := permService.IsPermissionSensitive(c.Request().Context(), requiredPerm)
					if err != nil {
						isSensitive = false
					}

					if isSensitive && iamCtx.UserType != "treasury_approver" && iamCtx.UserType != "tenant_admin" {
						continue
					}
					return next(c)
				}
			}

			logAuthorizationDenied(c, "INSUFFICIENT_PERMISSIONS", fmt.Sprintf("Required one of: %v", requiredPerms))
			return c.JSON(http.StatusForbidden, map[string]interface{}{
				"success": false,
				"error": map[string]interface{}{
					"code":    "AUTHORIZATION_FAILED",
					"message": "Insufficient permissions",
					"detail":  "Required one of: " + strings.Join(requiredPerms, ", "),
				},
			})
		}
	}
}

// ===== INTERFACES PARA SERVICIOS DE PERMISOS =====

// PermissionCache represents cached permission and role data
type PermissionCache struct {
	Permissions map[string]PermissionDTO `json:"permissions"`
	Roles       map[string]RoleDTO       `json:"roles"`
	UpdatedAt   string                   `json:"updated_at"`
}

// PermissionDTO represents a permission in DTO format
type PermissionDTO struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	Domain      string `json:"domain"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Description string `json:"description"`
	IsSensitive bool   `json:"is_sensitive"`
}

// RoleDTO represents a role in DTO format
type RoleDTO struct {
	ID          string          `json:"id"`
	Code        string          `json:"code"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	IsSystem    bool            `json:"is_system"`
	Permissions []PermissionDTO `json:"permissions"`
}

// PermissionService defines the interface for permission services
// This should be implemented by services that need database access
type PermissionService interface {
	// GetPermissionCache retrieves cached permission and role data
	GetPermissionCache(ctx context.Context) (*PermissionCache, error)

	// IsPermissionSensitive checks if a permission is sensitive
	IsPermissionSensitive(ctx context.Context, permissionCode string) (bool, error)

	// GetPermissionsForRole retrieves permissions for a specific role
	GetPermissionsForRole(ctx context.Context, roleCode string) ([]string, error)

	// GetPermissionsForRoles retrieves permissions for multiple roles
	GetPermissionsForRoles(ctx context.Context, roleCodes []string) ([]string, error)
}

// ===== FUNCIONES PARA CONSULTAR PERMISOS DESDE REDIS (SIN DEPENDENCIA DE BD) =====

// PermissionCacheRedis representa la estructura de cache de permisos en Redis
// Compatible con la estructura usada en admin-core
type PermissionCacheRedis struct {
	Permissions map[string]PermissionDTORedis `json:"permissions"`
	Roles       map[string]RoleDTORedis       `json:"roles"`
	RoleMapping map[string][]string           `json:"role_mapping"` // Mapeo: assignment.role -> system roles
	UpdatedAt   string                        `json:"updated_at"`   // ISO 8601 string
}

// PermissionDTORedis representa un permiso en el cache Redis
type PermissionDTORedis struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	Domain      string `json:"domain"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Description string `json:"description"`
	IsSensitive bool   `json:"is_sensitive"`
}

// RoleDTORedis representa un rol en el cache Redis
type RoleDTORedis struct {
	ID          string               `json:"id"`
	Code        string               `json:"code"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	IsSystem    bool                 `json:"is_system"`
	Permissions []PermissionDTORedis `json:"permissions"`
}

// ===== ESTRUCTURAS DE CACHE DE PERMISOS =====

// PermissionCacheLocal representa la estructura de cache de permisos en Redis
// Compatible con la estructura usada en admin-core
type PermissionCacheLocal struct {
	Permissions map[string]PermissionDTOLocal `json:"permissions"`
	Roles       map[string]RoleDTOLocal       `json:"roles"`
	RoleMapping map[string][]string           `json:"role_mapping"` // Mapeo: assignment.role -> system roles
	UpdatedAt   time.Time                     `json:"updated_at"`
}

// PermissionDTOLocal representa un permiso en el cache Redis
type PermissionDTOLocal struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	Domain      string `json:"domain"`
	Resource    string `json:"resource"`
	Action      string `json:"action"`
	Description string `json:"description"`
	IsSensitive bool   `json:"is_sensitive"`
}

// RoleDTOLocal representa un rol en el cache Redis
type RoleDTOLocal struct {
	ID          string               `json:"id"`
	Code        string               `json:"code"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	IsSystem    bool                 `json:"is_system"`
	Permissions []PermissionDTOLocal `json:"permissions"`
}

// IsPermissionSensitive verifica si un permiso es sensible consultando Redis cache directamente
// Esta función puede ser usada por cualquier microservicio sin necesidad de llamar a admin-core
// Parámetros:
//   - permissionCode: Código del permiso a verificar (ej: "transaction.payment.reverse")
//
// Retorna:
//   - bool: true si el permiso es sensible, false si no lo es o no se encuentra
//
// Nota: Esta función usa redis.Rdb directamente del paquete redis de multipay-libs
func IsPermissionSensitive(permissionCode string) bool {
	// Verificar que Redis esté inicializado
	if redis.Rdb == nil {
		// Si Redis no está inicializado, retornar false (no sensible) para no bloquear
		return false
	}

	// Consultar cache Redis compartido
	cacheKey := "permissions_cache"
	cachedData, err := redis.GetUniversalCacheTyped[PermissionCacheLocal](redis.Rdb, cacheKey)
	if err != nil {
		// Si no hay cache, retornar false (no sensible) para no bloquear
		// Esto puede ocurrir si el cache no está inicializado aún
		return false
	}

	permission, exists := cachedData.Permissions[permissionCode]
	if !exists {
		// Si el permiso no existe en cache, retornar false
		return false
	}

	return permission.IsSensitive
}

// IsPermissionSensitiveFromRedis verifica si un permiso es sensible consultando Redis directamente
// DEPRECATED: Usar IsPermissionSensitive en su lugar
// Esta función se mantiene por compatibilidad pero usa IsPermissionSensitive internamente
func IsPermissionSensitiveFromRedis(rdb interface{}, permissionCode string) (bool, error) {
	return IsPermissionSensitive(permissionCode), nil
}

// ===== ASSIGNMENT CLAIM Y FUNCIONES JWT V2 =====
// TODO: Mover a multipay-libs/iam - Estas estructuras y funciones deben estar en la librería compartida

// AssignmentClaim representa un assignment en el JWT v2
// Esta estructura debe estar en multipay-libs/iam para ser compartida entre microservicios
type AssignmentClaim struct {
	ID          string   `json:"id"`           // UUID del assignment
	TenantID    *string  `json:"tenant_id"`    // UUID del tenant (opcional)
	CountryCode string   `json:"country_code"` // Código del país
	PartnerID   *string  `json:"partner_id"`   // UUID del partner (opcional)
	Roles       []string `json:"roles"`        // Roles del assignment
	Perms       []string `json:"perms"`        // Permisos del assignment (derivados de roles)
}

// ExtractAssignmentsFromToken extrae assignments[] del token JWT parseado
// Esta función debe estar en multipay-libs/iam para ser compartida
func ExtractAssignmentsFromToken(tokenClaims map[string]interface{}) ([]AssignmentClaim, error) {
	assignmentsInterface, ok := tokenClaims["assignments"].([]interface{})
	if !ok {
		return nil, nil
	}

	var assignments []AssignmentClaim
	for _, ai := range assignmentsInterface {
		assignmentMap, ok := ai.(map[string]interface{})
		if !ok {
			continue
		}

		assignment := AssignmentClaim{}

		if id, ok := assignmentMap["id"].(string); ok {
			assignment.ID = id
		}
		if tenantID, ok := assignmentMap["tenant_id"].(string); ok {
			assignment.TenantID = &tenantID
		}
		if countryCode, ok := assignmentMap["country_code"].(string); ok {
			assignment.CountryCode = countryCode
		}
		if partnerID, ok := assignmentMap["partner_id"].(string); ok {
			assignment.PartnerID = &partnerID
		}

		if roles, ok := assignmentMap["roles"].([]interface{}); ok {
			assignment.Roles = make([]string, len(roles))
			for i, r := range roles {
				if role, ok := r.(string); ok {
					assignment.Roles[i] = role
				}
			}
		}

		if perms, ok := assignmentMap["perms"].([]interface{}); ok {
			assignment.Perms = make([]string, len(perms))
			for i, p := range perms {
				if perm, ok := p.(string); ok {
					assignment.Perms[i] = perm
				}
			}
		}

		assignments = append(assignments, assignment)
	}

	return assignments, nil
}

// GetActiveAssignmentID extrae el assignment_id activo del token
// Esta función debe estar en multipay-libs/iam para ser compartida
func GetActiveAssignmentID(tokenClaims map[string]interface{}) string {
	active, ok := tokenClaims["active"].(map[string]interface{})
	if !ok {
		return ""
	}

	assignmentID, ok := active["assignment_id"].(string)
	if !ok {
		return ""
	}

	return assignmentID
}

// ===== REQUIRE PERM DB - MIDDLEWARE DE AUTORIZACIÓN =====

// shouldBypassRequirePermDBByIP permite omitir la validación de permisos por IP.
// Configuración mediante IAM_BYPASS_IPS:
//   - Lista separada por comas
//   - Soporta IP exacta (ej: 10.0.0.5) y CIDR (ej: 10.0.0.0/24)
func shouldBypassRequirePermDBByIP(c echo.Context) bool {
	bypassIPs := strings.TrimSpace(os.Getenv("IAM_BYPASS_IPS"))
	fmt.Println("bypassIPs", bypassIPs)
	if bypassIPs == "" {
		return false
	}

	realIP := strings.TrimSpace(c.RealIP())
	if realIP == "" {
		return false
	}

	fmt.Println("realIP", realIP)

	parsedRealIP := net.ParseIP(realIP)
	if parsedRealIP == nil {
		return false
	}

	for _, candidate := range strings.Split(bypassIPs, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}

		// Coincidencia exacta de IP
		if candidate == realIP {
			return true
		}

		// Coincidencia por rango CIDR
		if strings.Contains(candidate, "/") {
			if _, ipNet, err := net.ParseCIDR(candidate); err == nil && ipNet != nil && ipNet.Contains(parsedRealIP) {
				return true
			}
		}
	}

	return false
}

// RequirePermDB valida que el usuario tenga el permiso requerido usando Redis cache
// Esta función no requiere gorm.DB, solo usa Redis para consultar permisos sensibles
// Parámetros:
//   - requiredPerm: Código del permiso requerido (ej: "transaction.payment.create")
//
// Retorna:
//   - echo.MiddlewareFunc: Middleware que valida el permiso
//
// Comportamiento:
//   - Si JWT_REQUIRED=false, permite acceso sin validación (útil para desarrollo)
//   - Si JWT_REQUIRED=true, valida que el usuario tenga el permiso en sus claims
//   - Valida permisos sensibles (requieren platform_admin, treasury_approver o tenant_admin)
//   - platform_admin tiene acceso a todos los permisos
func RequirePermDB(requiredPerm string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Verificar si JWT es requerido - si no, permitir acceso sin validación
			if !GetJWTRequired() {
				return next(c)
			}

			// Permitir bypass por IP para casos de infraestructura confiable.
			if shouldBypassRequirePermDBByIP(c) {
				return next(c)
			}

			// Extraer claims IAM del contexto (establecido por IAMAuthMiddleware)
			claims, ok := c.Get("iam_claims").(*IAMClaims)
			if !ok || claims == nil {
				fmt.Println("RequirePermDB - IAM claims not found in Echo context")
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "IAM claims not found in context",
					},
				})
			}

			// Verificar si el permiso es sensible consultando Redis
			if IsPermissionSensitive(requiredPerm) {
				// Permitir platform_admin, treasury_approver o tenant_admin (si tiene el permiso en scopes, se valida después)
				userType := claims.UserType
				if userType != "customer_admin" && userType != "platform_admin" && userType != "treasury_approver" && userType != "tenant_admin" && userType != "service_account" {
					return c.JSON(http.StatusForbidden, map[string]interface{}{
						"success": false,
						"error": map[string]interface{}{
							"code":    "AUTHORIZATION_FAILED",
							"message": "Insufficient permissions for sensitive operation",
							"detail":  "This operation requires platform_admin, treasury_approver or tenant_admin role",
						},
					})
				}
			}

			// Obtener permisos del assignment activo
			// En JWT v2, los permisos están en perms[] o scopes[]
			perms := claims.Scopes // Scopes contiene los permisos del assignment activo

			// Verificar si tiene el permiso requerido
			hasPermission := false
			for _, perm := range perms {
				if perm == requiredPerm {
					hasPermission = true
					break
				}
			}

			// Si no tiene el permiso, verificar si tiene platform_admin (todos los permisos)
			if !hasPermission {
				userType := claims.UserType
				if userType == "platform_admin" {
					hasPermission = true
				}
			}

			if !hasPermission {
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "Insufficient permissions",
						"detail":  "Required permission: " + requiredPerm,
					},
				})
			}

			return next(c)
		}
	}
}

// RequireAnyPermDB valida que el usuario tenga al menos uno de los permisos requeridos
// Parámetros:
//   - requiredPerms: Lista de códigos de permisos (al menos uno debe estar presente)
//
// Retorna:
//   - echo.MiddlewareFunc: Middleware que valida al menos uno de los permisos
func RequireAnyPermDB(requiredPerms ...string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Verificar si JWT es requerido - si no, permitir acceso sin validación
			if !GetJWTRequired() {
				return next(c)
			}

			claims, ok := c.Get("iam_claims").(*IAMClaims)
			if !ok || claims == nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "IAM claims not found in context",
					},
				})
			}

			perms := claims.Scopes
			userType := claims.UserType

			// platform_admin tiene todos los permisos
			if userType == "platform_admin" {
				return next(c)
			}

			// Verificar si tiene al menos uno de los permisos requeridos
			for _, requiredPerm := range requiredPerms {
				for _, perm := range perms {
					if perm == requiredPerm {
						// Verificar si es sensible: permitir treasury_approver o tenant_admin
						if IsPermissionSensitive(requiredPerm) && userType != "treasury_approver" && userType != "tenant_admin" {
							continue
						}
						return next(c)
					}
				}
			}

			return c.JSON(http.StatusForbidden, map[string]interface{}{
				"success": false,
				"error": map[string]interface{}{
					"code":    "AUTHORIZATION_FAILED",
					"message": "Insufficient permissions",
					"detail":  "Required one of: " + strings.Join(requiredPerms, ", "),
				},
			})
		}
	}
}

// ===== USER TYPE VALIDATION WITH CACHE =====

// UserTypeCache representa los tipos de usuario desde cache Redis
type UserTypeCache struct {
	UserTypes map[string]struct {
		Code string `json:"code"`
	} `json:"user_types"`
}

// GetUserTypesForUserCreation retorna los tipos de usuario que pueden crear usuarios
// Si no hay cache disponible, retorna valores por defecto
func GetUserTypesForUserCreation() []string {
	// Verificar que Redis esté inicializado
	if redis.Rdb == nil {
		// Si Redis no está inicializado, retornar valores por defecto
		return []string{"platform_admin", "tenant_admin"}
	}

	// Intentar obtener desde cache
	cacheKey := "user_types_cache"
	cachedData, err := redis.GetUniversalCacheTyped[UserTypeCache](redis.Rdb, cacheKey)
	if err == nil && cachedData.UserTypes != nil {
		var userTypes []string
		for code := range cachedData.UserTypes {
			userTypes = append(userTypes, code)
		}
		return userTypes
	}

	// Fallback a valores por defecto si no hay cache
	// Solo platform_admin y tenant_admin pueden crear usuarios
	return []string{"platform_admin", "tenant_admin"}
}

// RequireUserTypeDB valida que el usuario tenga uno de los tipos permitidos desde cache
// Similar a RequirePermDB pero para tipos de usuario
func RequireUserTypeDB() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Verificar si JWT es requerido - si no, permitir acceso sin validación
			if !GetJWTRequired() {
				return next(c)
			}

			// Obtener tipos de usuario permitidos desde cache
			allowedUserTypes := GetUserTypesForUserCreation()

			// Extraer claims IAM del contexto (establecido por IAMAuthMiddleware)
			claims, ok := c.Get("iam_claims").(*IAMClaims)
			if !ok || claims == nil {
				// Si no hay claims en el contexto, intentar obtener del IAMContext
				iamCtx, err := GetIAMContext(c)
				if err != nil || iamCtx == nil || iamCtx.UserType == "" {
					return c.JSON(http.StatusUnauthorized, map[string]interface{}{
						"success": false,
						"error": map[string]interface{}{
							"code":    "AUTHORIZATION_FAILED",
							"message": "IAM claims not found in context",
						},
					})
				}

				// Validar usando IAMContext
				userTypeValid := false
				for _, allowedType := range allowedUserTypes {
					if iamCtx.UserType == allowedType {
						userTypeValid = true
						break
					}
				}

				if !userTypeValid {
					return c.JSON(http.StatusForbidden, map[string]interface{}{
						"success": false,
						"error": map[string]interface{}{
							"code":    "IAM_USER_TYPE_NOT_ALLOWED",
							"message": "Tipo de usuario no permitido para esta operación",
						},
					})
				}

				return next(c)
			}

			// Validar usando IAMClaims
			if claims.UserType == "" {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "AUTHORIZATION_FAILED",
						"message": "User type not found in claims",
					},
				})
			}

			// Validar que el user_type esté en la lista permitida
			userTypeValid := false
			for _, allowedType := range allowedUserTypes {
				if claims.UserType == allowedType {
					userTypeValid = true
					break
				}
			}

			if !userTypeValid {
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "IAM_USER_TYPE_NOT_ALLOWED",
						"message": "Tipo de usuario no permitido para esta operación",
					},
				})
			}

			return next(c)
		}
	}
}

// RequireCustomerAccess valida que el usuario tenga owner_type="customer" y el scope requerido
func RequireAccountOwnership(requiredScope string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Extraer claims del contexto
			claims, ok := c.Get("iam_claims").(*IAMClaims)
			if !ok || claims == nil {
				return c.JSON(http.StatusUnauthorized, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "IAM_CLAIMS_NOT_FOUND",
						"message": "IAM claims not found",
					},
				})
			}

			// Validar owner_type
			if claims.OwnerType != "customer" {
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "IAM_INVALID_OWNER_TYPE",
						"message": "Access restricted to customers",
					},
				})
			}

			// Validar scope
			if !slices.Contains(claims.Scopes, requiredScope) {
				logAuthorizationDenied(c, "MISSING_REQUIRED_SCOPE", fmt.Sprintf("Required scope: %s", requiredScope))
				return c.JSON(http.StatusForbidden, map[string]interface{}{
					"success": false,
					"error": map[string]interface{}{
						"code":    "IAM_MISSING_SCOPE",
						"message": fmt.Sprintf("Required scope: %s", requiredScope),
					},
				})
			}

			return next(c)
		}
	}
}
