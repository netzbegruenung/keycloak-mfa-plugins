package netzbegruenung.keycloak.enforce_mfa;

import org.keycloak.testframework.ui.page.AbstractLoginPage;
import org.keycloak.testframework.ui.webdriver.ManagedWebDriver;

/** enforce-mfa.ftl - the screen offering the MFA methods a user can set up. */
public class EnforceMfaPage extends AbstractLoginPage {

	public EnforceMfaPage(ManagedWebDriver driver) {
		super(driver);
	}

	@Override
	public String getExpectedPageId() {
		return "login-enforce-mfa";
	}
}
