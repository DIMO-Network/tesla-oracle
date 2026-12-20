package app

import (
	"errors"

	"github.com/DIMO-Network/tesla-oracle/internal/signercheck"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// SignerCheck builds the middleware that refuses developer JWTs whose license signer has
// been disabled since they were minted. It guards the /v1/telemetry routes, which accept
// the DIMO Mobile license's developer JWTs. The check runs in-process against the chain.
func SignerCheck(checker signercheck.Checker, logger *zerolog.Logger) (fiber.Handler, error) {
	if checker == nil {
		return nil, errors.New("signer check needs a checker")
	}
	return signercheck.Middleware(signercheck.Config{
		Service: "tesla-oracle",
		Checker: checker,
		Token:   signercheck.MapClaimsToken("user"),
		Logger:  *logger,
	}), nil
}
