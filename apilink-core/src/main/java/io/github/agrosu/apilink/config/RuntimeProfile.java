package io.github.agrosu.apilink.config;

import java.util.Objects;

import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

@Component
public class RuntimeProfile {

	private static final Profiles LOCAL = Profiles.of("local");

	private static final Profiles PROD = Profiles.of("prod");

	private final boolean local;

	private final boolean prod;

	public RuntimeProfile(Environment environment) {
		Objects.requireNonNull(environment, "environment must not be null");
		this.local = environment.acceptsProfiles(LOCAL);
		this.prod = environment.acceptsProfiles(PROD);
	}

	public boolean isLocal() {
		return local;
	}

	public boolean isProd() {
		return prod;
	}

	public boolean isLocalOnly() {
		return local && !prod;
	}

}
