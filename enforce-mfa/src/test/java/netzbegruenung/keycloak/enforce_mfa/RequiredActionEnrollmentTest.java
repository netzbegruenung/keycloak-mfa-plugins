package netzbegruenung.keycloak.enforce_mfa;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class RequiredActionEnrollmentTest {

	private UserModel user;
	private SubjectCredentialManager credentials;

	@BeforeEach
	public void setup() {
		user = mock(UserModel.class);
		credentials = mock(SubjectCredentialManager.class);
		when(user.credentialManager()).thenReturn(credentials);
		when(user.getRequiredActionsStream()).thenAnswer(invocation -> Stream.empty());
	}

	@Test
	public void noOfferedActionIsSatisfiedWithoutCredential() {
		for (String action : EnforceMfaShared.REQUIRED_ACTION_OPTIONS) {
			assertFalse(isSatisfied(action), action + " must not be satisfied without a credential");
		}
	}

	@Test
	public void everyOfferedActionIsMappedToACredentialType() {
		when(credentials.isConfiguredFor(anyString()))
			.thenAnswer(invocation -> EnforceMfaShared.CREDENTIAL_TYPE_OPTIONS.contains(invocation.<String>getArgument(0)));

		for (String action : EnforceMfaShared.REQUIRED_ACTION_OPTIONS) {
			assertTrue(isSatisfied(action), action + " must be satisfied by its credential");
		}
	}

	@Test
	public void appRegisterIsSatisfiedByAppCredential() {
		when(credentials.isConfiguredFor("APP_CREDENTIAL")).thenReturn(true);

		assertTrue(isSatisfied("app-register"));
		assertFalse(isSatisfied(UserModel.RequiredAction.CONFIGURE_TOTP.name()));
	}

	@Test
	public void unknownActionIsNeverSatisfied() {
		when(credentials.isConfiguredFor(anyString())).thenReturn(true);

		assertFalse(isSatisfied("unknown-action"));
	}

	private boolean isSatisfied(String action) {
		return RequiredActionEnrollment.isSatisfied(null, null, user, action);
	}
}
