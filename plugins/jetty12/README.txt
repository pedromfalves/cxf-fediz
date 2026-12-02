Fediz configuration in Jetty 12
-------------------------------

The plugin is for web applications of the ee11 environment (Jakarta EE 11). The Jetty installation must be updated
before a Web Application can be deployed. In the Jetty base directory (${jetty.base}):

1) Copy the jars of the plugin to lib/fediz

2) Create modules/fediz.mod:

[description]
Adds the Apache CXF Fediz plugin to the ee11 environment

[environment]
ee11

[depend]
ee11-webapp
ee11-security

[lib]
lib/fediz/*.jar

3) Enable the module, with the others needed by the Web Application:

java -jar $JETTY_HOME/start.jar --add-modules=server,https,ee11-deploy,fediz

4) Create etc/fediz_config.xml. Relative paths in it are relative to ${jetty.base}.

5) Configure the Web Application, e.g. fedizhelloworld.war, with webapps/fedizhelloworld.xml:

<!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "https://jetty.org/configure_10_0.dtd">
<Configure class="org.eclipse.jetty.ee11.webapp.WebAppContext">
  <Set name="contextPath">/fedizhelloworld</Set>
  <Set name="war"><Property name="jetty.webapps"/>/fedizhelloworld.war</Set>
  <Get name="securityHandler">
    <Set name="loginService">
      <New class="org.apache.cxf.fediz.jetty12.FederationLoginService">
        <Set name="name">WSFED</Set>
      </New>
    </Set>
    <Set name="authenticator">
      <New class="org.apache.cxf.fediz.jetty12.FederationAuthenticator">
        <Set name="configFile">etc/fediz_config.xml</Set>
      </New>
    </Set>
  </Get>
</Configure>

and webapps/fedizhelloworld.properties:

environment=ee11

The URL the IdP sends its responses to, and the one for the sign-out cleanup, must be protected by a security
constraint of the Web Application.

The following wiki page explains the fediz configuration which is Container independent:
http://cxf.apache.org/fediz-configuration.html
