package io.github.agrosu.apilink.connector.openapi;

import java.util.List;
import java.util.Map;

import com.networknt.schema.SchemaRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OpenApiValidationSchemaTest {

	private final ObjectMapper mapper = new ObjectMapper();

	@Test
	void preservesNullableUnionsAndAllOfConstraintsThroughLocalReferences() {
		var document = mapper.readTree("""
				{
				  "openapi": "3.1.0",
				  "components": {"schemas": {
				    "Name": {"type":"string","minLength":3}
				  }},
				  "input": {
				    "type":"object",
				    "required":["name"],
				    "properties":{"name":{"anyOf":[
				      {"type":"null"},
				      {"allOf":[{"$ref":"#/components/schemas/Name"},{"minLength":5}]}
				    ]}}
				  }
				}
				""");
		var compiler = new OpenApiValidationSchema(document, mapper);
		var runtime = compiler.attachDefinitions(Map.of("allOf", List.of(compiler.compile(document.get("input")))));
		var schema = SchemaRegistry.withDialect(DefaultOpenApiInputValidator.SCHEMA_DIALECT)
			.getSchema(mapper.valueToTree(runtime));

		assertThat(schema.validate(mapper.readTree("{\"name\":null}"))).isEmpty();
		assertThat(schema.validate(mapper.readTree("{\"name\":\"valid\"}"))).isEmpty();
		assertThat(schema.validate(mapper.readTree("{\"name\":\"four\"}"))).isNotEmpty();
		assertThat(schema.validate(mapper.readTree("{}"))).isNotEmpty();
	}

	@Test
	void normalizesOpenApi30NullableTypesAndExclusiveBounds() {
		var document = mapper.readTree("""
				{
				  "openapi": "3.0.3",
				  "input": {"type":"integer","nullable":true,"minimum":3,"exclusiveMinimum":true}
				}
				""");
		var compiler = new OpenApiValidationSchema(document, mapper);
		var schema = SchemaRegistry.withDialect(DefaultOpenApiInputValidator.SCHEMA_DIALECT)
			.getSchema(mapper.valueToTree(compiler.compile(document.get("input"))));

		assertThat(schema.validate(mapper.readTree("null"))).isEmpty();
		assertThat(schema.validate(mapper.readTree("4"))).isEmpty();
		assertThat(schema.validate(mapper.readTree("3"))).isNotEmpty();
	}

	@ParameterizedTest
	@ValueSource(booleans = { true, false })
	void rejectsSameInstanceReferenceCyclesIndependentlyOfKeywordOrder(boolean propertyFirst) {
		String properties = """
				"properties":{"child":{"$ref":"#/$defs/Child"}}
				""";
		String composition = """
				"allOf":[{"$ref":"#/$defs/Child"}]
				""";
		String keywords = propertyFirst ? properties + "," + composition : composition + "," + properties;
		var document = mapper.readTree("""
				{
				  "openapi":"3.1.0",
				  "$defs":{
				    "Parent":{%s},
				    "Child":{"$ref":"#/$defs/Parent"}
				  },
				  "input":{"$ref":"#/$defs/Parent"}
				}
				""".formatted(keywords));
		var compiler = new OpenApiValidationSchema(document, mapper);
		Map<String, Object> inputSchema = Map.of("allOf", List.of(compiler.compile(document.get("input"))));

		assertThatThrownBy(() -> compiler.attachDefinitions(inputSchema)).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("reference cycle");
	}

	@Test
	void rejectsADefinitionThatDirectlyReferencesItself() {
		var document = mapper.readTree("""
				{
				  "openapi":"3.1.0",
				  "$defs":{"Folder":{"$ref":"#/$defs/Folder"}},
				  "input":{"$ref":"#/$defs/Folder"}
				}
				""");
		var compiler = new OpenApiValidationSchema(document, mapper);
		Map<String, Object> inputSchema = Map.of("allOf", List.of(compiler.compile(document.get("input"))));

		assertThatThrownBy(() -> compiler.attachDefinitions(inputSchema)).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("reference cycle");
	}

	@Test
	void preservesRecursionThroughAChildPropertyAndSharedReferences() {
		var document = mapper.readTree("""
				{
				  "openapi":"3.1.0",
				  "$defs":{"Folder":{
				    "type":"object",
				    "properties":{"child":{"$ref":"#/$defs/Folder"}}
				  }},
				  "input":{"properties":{
				    "left":{"$ref":"#/$defs/Folder"},
				    "right":{"$ref":"#/$defs/Folder"}
				  }}
				}
				""");
		var compiler = new OpenApiValidationSchema(document, mapper);
		var runtime = compiler.attachDefinitions(Map.of("allOf", List.of(compiler.compile(document.get("input")))));
		var schema = SchemaRegistry.withDialect(DefaultOpenApiInputValidator.SCHEMA_DIALECT)
			.getSchema(mapper.valueToTree(runtime));

		assertThat(schema.validate(mapper.readTree("{\"left\":{\"child\":{}},\"right\":{}}"))).isEmpty();
	}

}
