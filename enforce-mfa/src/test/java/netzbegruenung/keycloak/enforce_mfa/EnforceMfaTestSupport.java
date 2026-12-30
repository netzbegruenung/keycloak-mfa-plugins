package netzbegruenung.keycloak.enforce_mfa;

import jakarta.ws.rs.core.Response;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.models.Constants;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticationFlowRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.testframework.realm.ManagedRealm;

import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/** Builds browser flows around conditional-enforce-mfa via the admin REST API. */
final class EnforceMfaTestSupport {

	private EnforceMfaTestSupport() {
	}

	/**
	 * <pre>
	 * - Username Password Form     REQUIRED
	 * - Register MFA (subflow)     CONDITIONAL
	 * -- [condition]               REQUIRED
	 * -- Conditional Enforce MFA   REQUIRED
	 * </pre>
	 */
	static void createFlow(
		ManagedRealm realm,
		String alias,
		String conditionProviderId,
		Map<String, String> conditionConfig,
		List<String> offeredRequiredActions
	) {
		AuthenticationManagementResource flows = realm.admin().flows();

		AuthenticationFlowRepresentation flow = new AuthenticationFlowRepresentation();
		flow.setAlias(alias);
		flow.setProviderId("basic-flow");
		flow.setTopLevel(true);
		flow.setBuiltIn(false);
		try (Response response = flows.createFlow(flow)) {
			assertCreated(response);
		}

		addExecution(flows, alias, "auth-username-password-form", Map.of());

		String subflow = alias + "-register-mfa";
		flows.addExecutionFlow(alias, Map.of(
			"alias", subflow,
			"type", "basic-flow",
			"provider", "registration-page-form",
			"description", ""
		));
		setRequirement(flows, alias, execution -> subflow.equals(execution.getDisplayName()), "CONDITIONAL");

		addExecution(flows, subflow, conditionProviderId, conditionConfig);
		addExecution(flows, subflow, ConditionalEnforceMfaAuthenticatorFactory.PROVIDER_ID, Map.of(
			EnforceMfaShared.CONFIG_OFFERED, String.join(Constants.CFG_DELIMITER, offeredRequiredActions)
		));
	}

	static void useBrowserFlow(ManagedRealm realm, String alias) {
		var representation = realm.admin().toRepresentation();
		representation.setBrowserFlow(alias);
		realm.admin().update(representation);
	}

	private static void addExecution(
		AuthenticationManagementResource flows,
		String flowAlias,
		String providerId,
		Map<String, String> config
	) {
		flows.addExecution(flowAlias, Map.of("provider", providerId));
		AuthenticationExecutionInfoRepresentation execution =
			setRequirement(flows, flowAlias, e -> providerId.equals(e.getProviderId()), "REQUIRED");

		if (!config.isEmpty()) {
			AuthenticatorConfigRepresentation representation = new AuthenticatorConfigRepresentation();
			representation.setAlias(flowAlias + "-" + providerId);
			representation.setConfig(config);
			try (Response response = flows.newExecutionConfig(execution.getId(), representation)) {
				assertCreated(response);
			}
		}
	}

	private static AuthenticationExecutionInfoRepresentation setRequirement(
		AuthenticationManagementResource flows,
		String flowAlias,
		Predicate<AuthenticationExecutionInfoRepresentation> filter,
		String requirement
	) {
		AuthenticationExecutionInfoRepresentation execution = flows.getExecutions(flowAlias).stream()
			.filter(filter)
			.findFirst()
			.orElseThrow();
		execution.setRequirement(requirement);
		flows.updateExecutions(flowAlias, execution);
		return execution;
	}

	private static void assertCreated(Response response) {
		if (response.getStatus() != 201) {
			throw new IllegalStateException("Expected 201 but got " + response.getStatus() + ": " + response.readEntity(String.class));
		}
	}
}
