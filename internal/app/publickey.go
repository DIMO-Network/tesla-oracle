package app

import "github.com/gofiber/fiber/v2"

// TeslaPublicKeyPath is where Tesla fetches a Fleet API partner's public key. Virtual-key pairing
// (TESLA_VIRTUAL_KEY_URL, https://www.tesla.com/_ak/<domain>) makes the Tesla app fetch
// https://<domain>/.well-known/appspecific/com.tesla.3p.public-key.pem.
const TeslaPublicKeyPath = "/.well-known/appspecific/com.tesla.3p.public-key.pem"

// publicKeyHandler serves the partner public key exactly as configured, or 404 when none is configured.
func publicKeyHandler(pem string) fiber.Handler {
	body := []byte(pem)
	return func(c *fiber.Ctx) error {
		if len(body) == 0 {
			return fiber.ErrNotFound
		}
		c.Set(fiber.HeaderContentType, "text/plain; charset=utf-8")
		return c.Send(body)
	}
}
