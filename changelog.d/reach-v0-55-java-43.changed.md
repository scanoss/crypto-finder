- Java graphs are now `graph-algo-43` (reach v0.55.0): the constructors of
  classes a dependency-injection container creates (Spring `@Component`,
  `@Service`, `@Controller` and the other stereotypes, CDI scopes, Micronaut,
  EJB, and any `@Inject` or `@Autowired` constructor) are framework entry
  points, together with their field initializers and initializer blocks.
  Crypto in such a constructor, which no application code calls directly, now
  reads `reachable` instead of `unreachable`. Stored Java graphs under
  `graph-algo-42` are re-mined.
