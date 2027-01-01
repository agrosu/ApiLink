package io.github.agrosu.apilink;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.stereotype.Component;
import org.springframework.stereotype.Repository;

class SpringCleanCodeFitnessTest {

	private static final int MAX_BEAN_CONSTRUCTOR_PARAMS = 5;

	private static final String BASE_PACKAGE = "io.github.agrosu.apilink";

	@Test
	void springBeansAreNonFinalAndUseConstructorInjectionOnly() {
		List<Class<?>> beans = scanCoreSpringBeans();
		assertThat(beans).isNotEmpty();

		for (Class<?> bean : beans) {
			if (!bean.isRecord()) {
				assertThat(Modifier.isFinal(bean.getModifiers()))
					.as("Spring bean %s must not be final so CGLIB proxies work", bean.getName())
					.isFalse();
			}
			for (Field field : bean.getDeclaredFields()) {
				assertThat(field.isAnnotationPresent(Autowired.class))
					.as("Field injection banned on %s.%s", bean.getName(), field.getName())
					.isFalse();
				assertThat(field.isAnnotationPresent(Value.class))
					.as("Scattered @Value field banned on %s.%s", bean.getName(), field.getName())
					.isFalse();
			}
		}
	}

	@Test
	void springBeanInjectionConstructorsStayWithinFiveTypedCollaborators() {
		for (Class<?> bean : scanCoreSpringBeans()) {
			Constructor<?> injectionCtor = resolveInjectionConstructor(bean);
			if (injectionCtor == null) {
				continue;
			}
			Class<?>[] params = injectionCtor.getParameterTypes();
			assertThat(params.length)
				.as("Spring bean constructor %s exceeds max %d collaborators", injectionCtor,
						MAX_BEAN_CONSTRUCTOR_PARAMS)
				.isLessThanOrEqualTo(MAX_BEAN_CONSTRUCTOR_PARAMS);
			for (Class<?> param : params) {
				boolean forbiddenRaw = param == String.class || param == URI.class || Map.class.isAssignableFrom(param)
						|| Set.class.isAssignableFrom(param)
						|| (param.getPackage() != null && "java.util.function".equals(param.getPackageName()));
				assertThat(forbiddenRaw)
					.as("Spring bean constructor %s injects raw parameter type %s", injectionCtor, param.getName())
					.isFalse();
			}
		}
	}

	@Test
	void noCompoundOrNegatedProfileExpressionsExistOnCoreBeans() {
		for (Class<?> bean : scanCoreSpringBeans()) {
			assertSimpleProfiles(bean.getName(), AnnotatedElementUtils.findMergedAnnotation(bean, Profile.class));
			for (Method method : bean.getDeclaredMethods()) {
				assertSimpleProfiles(bean.getName() + "#" + method.getName(),
						AnnotatedElementUtils.findMergedAnnotation(method, Profile.class));
			}
		}
	}

	private static void assertSimpleProfiles(String target, Profile profile) {
		if (profile == null) {
			return;
		}
		for (String expr : profile.value()) {
			assertThat(expr).as("Compound or negated @Profile forbidden on %s", target)
				.doesNotContain("&")
				.doesNotContain("|")
				.doesNotContain("!");
		}
	}

	private static Constructor<?> resolveInjectionConstructor(Class<?> bean) {
		List<Constructor<?>> autowired = Arrays.stream(bean.getDeclaredConstructors())
			.filter(ctor -> ctor.isAnnotationPresent(Autowired.class))
			.toList();
		if (autowired.size() == 1) {
			return autowired.getFirst();
		}
		Constructor<?>[] publicCtors = bean.getConstructors();
		return publicCtors.length == 1 ? publicCtors[0] : null;
	}

	private static List<Class<?>> scanCoreSpringBeans() {
		ClassPathScanningCandidateComponentProvider scanner = new ClassPathScanningCandidateComponentProvider(false);
		scanner.addIncludeFilter(new AnnotationTypeFilter(Component.class));
		scanner.addIncludeFilter(new AnnotationTypeFilter(Repository.class));

		List<Class<?>> beans = new ArrayList<>();
		for (BeanDefinition def : scanner.findCandidateComponents(BASE_PACKAGE)) {
			String className = def.getBeanClassName();
			if (className == null || className.startsWith("io.github.agrosu.apilink.server.")) {
				continue;
			}
			try {
				beans.add(Class.forName(className));
			}
			catch (ClassNotFoundException ex) {
				throw new IllegalStateException("Failed to load scanned bean class: " + className, ex);
			}
		}
		return beans;
	}

}
