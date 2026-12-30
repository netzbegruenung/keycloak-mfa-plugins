package netzbegruenung.keycloak.enforce_mfa;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.UserModel;
import org.keycloak.testframework.annotations.InjectEvents;
import org.keycloak.testframework.annotations.InjectKeycloakUrls;
import org.keycloak.testframework.annotations.InjectRealm;
import org.keycloak.testframework.annotations.InjectUser;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.annotations.TestSetup;
import org.keycloak.testframework.events.Events;
import org.keycloak.testframework.injection.LifeCycle;
import org.keycloak.testframework.oauth.OAuthClient;
import org.keycloak.testframework.oauth.annotations.InjectOAuthClient;
import org.keycloak.testframework.realm.ManagedRealm;
import org.keycloak.testframework.realm.ManagedUser;
import org.keycloak.testframework.realm.UserBuilder;
import org.keycloak.testframework.realm.UserConfig;
import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;
import org.keycloak.testframework.server.KeycloakUrls;
import org.keycloak.testframework.ui.annotations.InjectPage;
import org.keycloak.testframework.ui.annotations.InjectWebDriver;
import org.keycloak.testframework.ui.page.LoginPage;
import org.keycloak.testframework.ui.webdriver.ManagedWebDriver;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * A user without any MFA credential has to stay on the enrollment screen, also when the page is
 * reloaded and Keycloak evaluates the flow again.
 */
@KeycloakIntegrationTest(config = ConditionalEnforceMfaFlowTest.ServerConfig.class)
public class ConditionalEnforceMfaFlowTest {

	private static final String USER_CONFIGURED_FLOW = "enforce-user-configured";
	private static final String MFA_CREDENTIAL_FLOW = "enforce-mfa-credential";

	// app-register is provided by app-authenticator, which isn't deployed here. Its id in the
	// config is enough to cover the enrollment check; the screen itself then only lists TOTP.
	private static final List<String> OFFERED = List.of(UserModel.RequiredAction.CONFIGURE_TOTP.name(), "app-register");

	@InjectRealm
	ManagedRealm managedRealm;

	@InjectUser(config = NoMfaUserConfig.class, lifecycle = LifeCycle.METHOD)
	ManagedUser user;

	@InjectWebDriver
	ManagedWebDriver driver;

	@InjectOAuthClient
	OAuthClient oauth;

	@InjectEvents
	Events events;

	@InjectPage
	LoginPage loginPage;

	@InjectPage
	EnforceMfaPage enforceMfaPage;

	@InjectKeycloakUrls
	KeycloakUrls keycloakUrls;

	@TestSetup
	public void setup() {
		EnforceMfaTestSupport.createFlow(managedRealm, USER_CONFIGURED_FLOW, "conditional-user-configured", Map.of(), OFFERED);
		EnforceMfaTestSupport.createFlow(managedRealm, MFA_CREDENTIAL_FLOW, MfaCredentialConditionFactory.PROVIDER_ID, Map.of(
			MfaCredentialConditionFactory.CONFIG_CREDENTIAL_TYPES, "otp##APP_CREDENTIAL",
			MfaCredentialConditionFactory.CONFIG_COMBINE, MfaCredentialConditionFactory.COMBINE_ANY,
			MfaCredentialConditionFactory.CONFIG_INVERT_MATCH, "true"
		), OFFERED);
	}

	@BeforeEach
	public void clearState() {
		driver.open(keycloakUrls.getBase());
		driver.cookies().deleteAll();
		events.clear();
	}

	@Test
	public void enrollmentStaysRequiredWithUserConfiguredCondition() {
		assertEnrollmentStaysRequired(USER_CONFIGURED_FLOW);
	}

	@Test
	public void enrollmentStaysRequiredWithMfaCredentialCondition() {
		assertEnrollmentStaysRequired(MFA_CREDENTIAL_FLOW);
	}

	private void assertEnrollmentStaysRequired(String flowAlias) {
		EnforceMfaTestSupport.useBrowserFlow(managedRealm, flowAlias);

		oauth.openLoginForm();
		loginPage.fillLogin(user.getUsername(), user.getPassword());
		loginPage.submit();
		enforceMfaPage.assertCurrent();

		driver.driver().navigate().refresh();

		enforceMfaPage.assertCurrent();
		assertNull(events.poll(), "Expected neither a login nor a login error");
	}

	public static class NoMfaUserConfig implements UserConfig {
		@Override
		public UserBuilder configure(UserBuilder user) {
			return user.username("no-mfa-user")
				.password("password")
				.name("No", "Mfa")
				.email("no-mfa@example.com")
				.emailVerified(true);
		}
	}

	public static class ServerConfig implements KeycloakServerConfig {
		@Override
		public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
			return config.dependencyCurrentProject();
		}
	}
}
