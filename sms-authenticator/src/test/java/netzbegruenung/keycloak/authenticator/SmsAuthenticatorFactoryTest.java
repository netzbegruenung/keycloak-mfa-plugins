package netzbegruenung.keycloak.authenticator;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class SmsAuthenticatorFactoryTest {

	@Test
	@DisplayName("the API secret is declared secret, so Keycloak masks it in the admin API")
	void apiTokenIsSecret() {
		assertTrue(new SmsAuthenticatorFactory().getConfigProperties().stream()
			.anyMatch(property -> property.getName().equals("apitoken") && property.isSecret()));
	}
}
