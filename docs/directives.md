# Lines that jetgate reads from other servers

jetgate starts with the configuration of nginx, Apache, HAProxy or Caddy as it is. This page lists every line that it reads. How you try it and
move your sites is in [Switching from another web server](switching.md).

- **Read:** the line counts as in the other server. Where a value or an option is not possible, `jetgate check` names the line and says what to
  write instead.
- **Accepted without effect:** jetgate decides this itself, for example the size of its buffers and the protection of TLS, or it has no such
  part. `jetgate check` lists these lines with the reason.
- **Every other line:** jetgate does not start with it and names it, so no rule is lost without your knowledge.

```sh
jetgate check /etc/nginx/nginx.conf
```

A test compares these tables with the program, so they are complete for this version.

## nginx, Angie, OpenResty and Tengine

The names of the parts are those of the modules in the documentation of nginx. The row `others` contains lines of Angie and of modules from
other authors. Files for the ModSecurity module are read too, and [The language of rule files](rules.md) lists what they can contain.

<!-- nginx -->
| Part | Read | Accepted without effect |
| --- | --- | --- |
| http_core | `alias`, `client_body_timeout`, `client_header_timeout`, `client_max_body_size`, `default_type`, `disable_symlinks`, `error_page`, `ignore_invalid_headers`, `internal`, `keepalive_timeout`, `limit_except`, `limit_rate_after`, `limit_rate`, `listen`, `location`, `resolver`, `root`, `satisfy`, `send_timeout`, `server_name`, `server`, `try_files`, `types`, `underscores_in_headers` | `absolute_redirect`, `aio_write`, `aio`, `auth_delay`, `chunked_transfer_encoding`, `client_body_buffer_size`, `client_body_early_read`, `client_body_in_file_only`, `client_body_in_single_buffer`, `client_body_temp_path`, `client_header_buffer_size`, `connection_pool_size`, `directio_alignment`, `directio`, `early_hints`, `error_log_tag`, `etag`, `if_modified_since`, `keepalive_disable`, `keepalive_min_timeout`, `keepalive_requests`, `keepalive_time`, `large_client_header_buffers`, `lingering_close`, `lingering_time`, `lingering_timeout`, `log_not_found`, `log_subrequest`, `max_headers`, `max_ranges`, `merge_slashes`, `msie_padding`, `msie_refresh`, `open_file_cache_errors`, `open_file_cache_min_uses`, `open_file_cache_valid`, `open_file_cache`, `output_buffers`, `port_in_redirect`, `postpone_output`, `read_ahead`, `recursive_error_pages`, `request_pool_size`, `reset_timedout_connection`, `resolver_timeout`, `send_lowat`, `sendfile_max_chunk`, `sendfile`, `server_name_in_redirect`, `server_names_hash_bucket_size`, `server_names_hash_max_size`, `server_tokens`, `subrequest_output_buffer_size`, `tcp_nodelay`, `tcp_nopush`, `types_hash_bucket_size`, `types_hash_max_size`, `variables_hash_bucket_size`, `variables_hash_max_size` |
| core | `accept_mutex_delay`, `accept_mutex`, `daemon`, `debug_connection`, `debug_points`, `env`, `error_log`, `events`, `include`, `load_module`, `lock_file`, `master_process`, `pid`, `user`, `worker_processes`, `worker_shutdown_timeout` | `multi_accept`, `pcre_jit`, `ssl_engine`, `ssl_object_cache_inheritable`, `stall_threshold`, `thread_pool`, `timer_resolution`, `use`, `worker_aio_requests`, `worker_connections`, `worker_cpu_affinity`, `worker_priority`, `worker_rlimit_core`, `worker_rlimit_nofile`, `working_directory` |
| http_acme | `acme_certificate`, `acme_issuer`, `ssl_trusted_certificate`, `ssl_verify` | `acme_shared_zone` |
| http_log | `access_log`, `log_format` | `open_log_file_cache` |
| stream_log | `access_log` | `log_format`, `open_log_file_cache` |
| http_headers | `add_header_inherit`, `add_header`, `expires` |  |
| http_access | `allow`, `deny` |  |
| stream_access | `allow`, `deny` |  |
| http_api | `api` | `status_zone` |
| http_auth_basic | `auth_basic_user_file`, `auth_basic` |  |
| http_auth_jwt | `auth_jwt_claim_set`, `auth_jwt_header_set`, `auth_jwt_key_file`, `auth_jwt_key_request`, `auth_jwt_leeway`, `auth_jwt_require`, `auth_jwt_type`, `auth_jwt` | `auth_jwt_key_cache` |
| http_oidc | `auth_oidc`, `oidc_provider`, `ssl_crl`, `ssl_trusted_certificate` |  |
| http_auth_request | `auth_request_set`, `auth_request` |  |
| http_autoindex | `autoindex_exact_size`, `autoindex_format`, `autoindex_localtime`, `autoindex` |  |
| http_rewrite | `break`, `if`, `return`, `rewrite`, `set` | `rewrite_log`, `uninitialized_variable_warn` |
| http_charset | `charset_map`, `charset`, `override_charset`, `source_charset` | `charset_types` |
| http_dav | `create_full_put_path`, `dav_access`, `dav_methods`, `min_delete_depth` |  |
| http_fastcgi | `fastcgi_bind`, `fastcgi_buffering`, `fastcgi_cache_bypass`, `fastcgi_cache_key`, `fastcgi_cache_lock`, `fastcgi_cache_min_uses`, `fastcgi_cache_path`, `fastcgi_cache_purge`, `fastcgi_cache_use_stale`, `fastcgi_cache_valid`, `fastcgi_cache`, `fastcgi_connect_timeout`, `fastcgi_hide_header`, `fastcgi_ignore_client_abort`, `fastcgi_ignore_headers`, `fastcgi_index`, `fastcgi_intercept_errors`, `fastcgi_keep_conn`, `fastcgi_max_temp_file_size`, `fastcgi_next_upstream_timeout`, `fastcgi_next_upstream_tries`, `fastcgi_next_upstream`, `fastcgi_no_cache`, `fastcgi_param`, `fastcgi_pass_header`, `fastcgi_pass_request_body`, `fastcgi_pass_request_headers`, `fastcgi_pass`, `fastcgi_read_timeout`, `fastcgi_request_buffering`, `fastcgi_send_timeout` | `fastcgi_allow_upstream`, `fastcgi_bind_dynamic`, `fastcgi_buffer_size`, `fastcgi_buffers`, `fastcgi_busy_buffers_size`, `fastcgi_cache_background_update`, `fastcgi_cache_lock_age`, `fastcgi_cache_lock_timeout`, `fastcgi_cache_max_range_offset`, `fastcgi_cache_revalidate`, `fastcgi_catch_stderr`, `fastcgi_force_ranges`, `fastcgi_limit_rate`, `fastcgi_request_dynamic`, `fastcgi_send_lowat`, `fastcgi_socket_keepalive`, `fastcgi_socket_rcvbuf`, `fastcgi_socket_sndbuf`, `fastcgi_split_path_info`, `fastcgi_temp_file_write_size`, `fastcgi_temp_path` |
| http_flv |  | `flv` |
| http_geo | `geo` |  |
| google_perftools |  | `google_perftools_profiles` |
| http_grpc | `grpc_bind`, `grpc_connect_timeout`, `grpc_hide_header`, `grpc_ignore_headers`, `grpc_intercept_errors`, `grpc_next_upstream_timeout`, `grpc_next_upstream_tries`, `grpc_next_upstream`, `grpc_pass_header`, `grpc_pass`, `grpc_read_timeout`, `grpc_send_timeout`, `grpc_set_header`, `grpc_ssl_certificate_key`, `grpc_ssl_certificate`, `grpc_ssl_crl`, `grpc_ssl_name`, `grpc_ssl_password_file`, `grpc_ssl_trusted_certificate`, `grpc_ssl_verify` | `grpc_allow_upstream`, `grpc_bind_dynamic`, `grpc_buffer_size`, `grpc_request_dynamic`, `grpc_socket_keepalive`, `grpc_socket_rcvbuf`, `grpc_socket_sndbuf`, `grpc_ssl_certificate_cache`, `grpc_ssl_ciphers`, `grpc_ssl_conf_command`, `grpc_ssl_key_log`, `grpc_ssl_protocols`, `grpc_ssl_server_name`, `grpc_ssl_session_reuse`, `grpc_ssl_verify_depth` |
| http_gunzip | `gunzip` | `gunzip_buffers` |
| http_gzip | `gzip_types`, `gzip` | `gzip_buffers`, `gzip_comp_level`, `gzip_disable`, `gzip_http_version`, `gzip_min_length`, `gzip_proxied`, `gzip_vary` |
| http_gzip_static | `gzip_static` |  |
| http_upstream | `keepalive_timeout`, `resolver`, `server`, `upstream` | `keepalive_requests`, `keepalive_time`, `ntlm`, `resolver_timeout` |
| stream_upstream | `server`, `upstream` | `resolver_timeout` |
| http_upstream_hc | `health_check`, `match` |  |
| http_v2 |  | `http2_body_preread_size`, `http2_chunk_size`, `http2_idle_timeout`, `http2_max_concurrent_pushes`, `http2_max_concurrent_streams`, `http2_max_field_size`, `http2_max_header_size`, `http2_max_requests`, `http2_push_preload`, `http2_push`, `http2_recv_buffer_size`, `http2_recv_timeout`, `http2` |
| http_v3 |  | `http3_hq`, `http3_max_concurrent_streams`, `http3_stream_buffer_size`, `http3`, `quic_active_connection_id_limit`, `quic_bpf`, `quic_gso`, `quic_host_key`, `quic_retry` |
| http_index | `index` |  |
| http_limit_conn | `limit_conn_dry_run`, `limit_conn_status`, `limit_conn_zone`, `limit_conn` | `limit_conn_log_level` |
| stream_limit_conn |  | `limit_conn_log_level` |
| http_limit_req | `limit_req_dry_run`, `limit_req_status`, `limit_req_zone`, `limit_req` | `limit_req_log_level` |
| stream_core | `listen`, `server` | `preread_buffer_size`, `preread_timeout`, `resolver_timeout`, `server_name`, `server_names_hash_bucket_size`, `server_names_hash_max_size`, `tcp_nodelay`, `variables_hash_bucket_size`, `variables_hash_max_size` |
| http_map | `map` | `map_hash_bucket_size`, `map_hash_max_size` |
| stream_map | `map` | `map_hash_bucket_size`, `map_hash_max_size` |
| http_memcached | `memcached_bind`, `memcached_connect_timeout`, `memcached_gzip_flag`, `memcached_next_upstream_timeout`, `memcached_next_upstream_tries`, `memcached_next_upstream`, `memcached_pass`, `memcached_read_timeout`, `memcached_send_timeout` | `memcached_allow_upstream`, `memcached_bind_dynamic`, `memcached_buffer_size`, `memcached_socket_keepalive` |
| http_mirror | `mirror_request_body`, `mirror` |  |
| http_mp4 |  | `mp4_buffer_size`, `mp4_limit_rate_after`, `mp4_limit_rate`, `mp4_max_buffer_size`, `mp4_start_key_frame`, `mp4` |
| otel |  | `otel_exporter`, `otel_resource_attr`, `otel_service_name`, `otel_span_attr`, `otel_span_name`, `otel_trace_context`, `otel_trace` |
| http_proxy | `proxy_bind`, `proxy_buffering`, `proxy_cache_bypass`, `proxy_cache_key`, `proxy_cache_lock`, `proxy_cache_min_uses`, `proxy_cache_path`, `proxy_cache_purge`, `proxy_cache_use_stale`, `proxy_cache_valid`, `proxy_cache`, `proxy_connect_timeout`, `proxy_cookie_domain`, `proxy_cookie_flags`, `proxy_cookie_path`, `proxy_hide_header`, `proxy_ignore_client_abort`, `proxy_ignore_headers`, `proxy_intercept_errors`, `proxy_max_temp_file_size`, `proxy_next_upstream_timeout`, `proxy_next_upstream_tries`, `proxy_next_upstream`, `proxy_no_cache`, `proxy_pass_header`, `proxy_pass_request_body`, `proxy_pass_request_headers`, `proxy_pass`, `proxy_read_timeout`, `proxy_redirect`, `proxy_request_buffering`, `proxy_send_timeout`, `proxy_set_header`, `proxy_ssl_certificate_key`, `proxy_ssl_certificate`, `proxy_ssl_crl`, `proxy_ssl_name`, `proxy_ssl_password_file`, `proxy_ssl_trusted_certificate`, `proxy_ssl_verify` | `proxy_allow_upstream`, `proxy_bind_dynamic`, `proxy_buffer_size`, `proxy_buffers`, `proxy_busy_buffers_size`, `proxy_cache_background_update`, `proxy_cache_convert_head`, `proxy_cache_lock_age`, `proxy_cache_lock_timeout`, `proxy_cache_max_range_offset`, `proxy_cache_revalidate`, `proxy_force_ranges`, `proxy_headers_hash_bucket_size`, `proxy_headers_hash_max_size`, `proxy_http_version`, `proxy_limit_rate`, `proxy_request_dynamic`, `proxy_send_lowat`, `proxy_socket_keepalive`, `proxy_socket_rcvbuf`, `proxy_socket_sndbuf`, `proxy_ssl_certificate_cache`, `proxy_ssl_ciphers`, `proxy_ssl_conf_command`, `proxy_ssl_key_log`, `proxy_ssl_protocols`, `proxy_ssl_server_name`, `proxy_ssl_session_reuse`, `proxy_ssl_verify_depth`, `proxy_temp_file_write_size`, `proxy_temp_path` |
| stream_proxy | `proxy_bind`, `proxy_connect_timeout`, `proxy_pass`, `proxy_protocol`, `proxy_responses`, `proxy_timeout` | `proxy_bind_dynamic`, `proxy_buffer_size`, `proxy_next_upstream_timeout`, `proxy_next_upstream_tries`, `proxy_next_upstream`, `proxy_requests`, `proxy_socket_keepalive`, `proxy_socket_rcvbuf`, `proxy_socket_sndbuf`, `proxy_ssl_alpn`, `proxy_ssl_certificate_cache`, `proxy_ssl_certificate_key`, `proxy_ssl_certificate`, `proxy_ssl_ciphers`, `proxy_ssl_conf_command`, `proxy_ssl_crl`, `proxy_ssl_key_log`, `proxy_ssl_name`, `proxy_ssl_password_file`, `proxy_ssl_protocols`, `proxy_ssl_server_name`, `proxy_ssl_session_reuse`, `proxy_ssl_trusted_certificate`, `proxy_ssl_verify_depth`, `proxy_ssl_verify` |
| http_realip | `real_ip_header`, `real_ip_recursive`, `set_real_ip_from` |  |
| http_referer | `valid_referers` | `referer_hash_bucket_size`, `referer_hash_max_size` |
| http_scgi | `scgi_bind`, `scgi_buffering`, `scgi_cache_bypass`, `scgi_cache_key`, `scgi_cache_lock`, `scgi_cache_min_uses`, `scgi_cache_path`, `scgi_cache_purge`, `scgi_cache_use_stale`, `scgi_cache_valid`, `scgi_cache`, `scgi_connect_timeout`, `scgi_hide_header`, `scgi_ignore_client_abort`, `scgi_ignore_headers`, `scgi_intercept_errors`, `scgi_max_temp_file_size`, `scgi_next_upstream_timeout`, `scgi_next_upstream_tries`, `scgi_next_upstream`, `scgi_no_cache`, `scgi_param`, `scgi_pass_header`, `scgi_pass_request_body`, `scgi_pass_request_headers`, `scgi_pass`, `scgi_read_timeout`, `scgi_request_buffering`, `scgi_send_timeout` | `scgi_allow_upstream`, `scgi_bind_dynamic`, `scgi_buffer_size`, `scgi_buffers`, `scgi_busy_buffers_size`, `scgi_cache_background_update`, `scgi_cache_lock_age`, `scgi_cache_lock_timeout`, `scgi_cache_max_range_offset`, `scgi_cache_revalidate`, `scgi_force_ranges`, `scgi_limit_rate`, `scgi_request_dynamic`, `scgi_socket_keepalive`, `scgi_socket_rcvbuf`, `scgi_socket_sndbuf`, `scgi_temp_file_write_size`, `scgi_temp_path` |
| http_secure_link | `secure_link_md5`, `secure_link` |  |
| stream_realip | `set_real_ip_from` |  |
| http_slice | `slice` |  |
| http_split_clients | `split_clients` |  |
| http_ssi | `ssi_last_modified`, `ssi_types`, `ssi` | `ssi_min_file_chunk`, `ssi_silent_errors`, `ssi_value_length` |
| http_ssl | `ssl_certificate_key`, `ssl_certificate`, `ssl_client_certificate`, `ssl_crl`, `ssl_ecdh_curve`, `ssl_password_file`, `ssl_protocols`, `ssl_reject_handshake`, `ssl_trusted_certificate`, `ssl_verify_client` | `ssl_buffer_size`, `ssl_certificate_cache`, `ssl_certificate_compression`, `ssl_ciphers`, `ssl_conf_command`, `ssl_dhparam`, `ssl_early_data`, `ssl_ech_file`, `ssl_key_log`, `ssl_ocsp_cache`, `ssl_ocsp_responder`, `ssl_ocsp`, `ssl_prefer_server_ciphers`, `ssl_session_cache`, `ssl_session_ticket_key`, `ssl_session_tickets`, `ssl_session_timeout`, `ssl_stapling_file`, `ssl_stapling_responder`, `ssl_stapling_verify`, `ssl_stapling`, `ssl_verify_depth`, `ssl` |
| stream_ssl | `ssl_certificate_key`, `ssl_certificate`, `ssl_client_certificate`, `ssl_crl`, `ssl_ecdh_curve`, `ssl_password_file`, `ssl_protocols`, `ssl_reject_handshake`, `ssl_trusted_certificate`, `ssl_verify_client` | `ssl_certificate_cache`, `ssl_certificate_compression`, `ssl_ciphers`, `ssl_conf_command`, `ssl_dhparam`, `ssl_ech_file`, `ssl_handshake_timeout`, `ssl_key_log`, `ssl_ocsp_cache`, `ssl_ocsp_responder`, `ssl_ocsp`, `ssl_prefer_server_ciphers`, `ssl_session_cache`, `ssl_session_ticket_key`, `ssl_session_tickets`, `ssl_session_timeout`, `ssl_stapling_file`, `ssl_stapling_responder`, `ssl_stapling_verify`, `ssl_stapling`, `ssl_verify_depth` |
| stream_ssl_preread |  | `ssl_preread` |
| http_status |  | `status_zone` |
| http_stub_status | `stub_status` |  |
| http_sub | `sub_filter_last_modified`, `sub_filter_once`, `sub_filter_types`, `sub_filter` |  |
| http_uwsgi | `uwsgi_bind`, `uwsgi_buffering`, `uwsgi_cache_bypass`, `uwsgi_cache_key`, `uwsgi_cache_lock`, `uwsgi_cache_min_uses`, `uwsgi_cache_path`, `uwsgi_cache_purge`, `uwsgi_cache_use_stale`, `uwsgi_cache_valid`, `uwsgi_cache`, `uwsgi_connect_timeout`, `uwsgi_hide_header`, `uwsgi_ignore_client_abort`, `uwsgi_ignore_headers`, `uwsgi_intercept_errors`, `uwsgi_max_temp_file_size`, `uwsgi_modifier1`, `uwsgi_modifier2`, `uwsgi_next_upstream_timeout`, `uwsgi_next_upstream_tries`, `uwsgi_next_upstream`, `uwsgi_no_cache`, `uwsgi_param`, `uwsgi_pass_header`, `uwsgi_pass_request_body`, `uwsgi_pass_request_headers`, `uwsgi_pass`, `uwsgi_read_timeout`, `uwsgi_request_buffering`, `uwsgi_send_timeout`, `uwsgi_ssl_certificate_key`, `uwsgi_ssl_certificate`, `uwsgi_ssl_crl`, `uwsgi_ssl_name`, `uwsgi_ssl_password_file`, `uwsgi_ssl_trusted_certificate`, `uwsgi_ssl_verify` | `uwsgi_allow_upstream`, `uwsgi_bind_dynamic`, `uwsgi_buffer_size`, `uwsgi_buffers`, `uwsgi_busy_buffers_size`, `uwsgi_cache_background_update`, `uwsgi_cache_lock_age`, `uwsgi_cache_lock_timeout`, `uwsgi_cache_max_range_offset`, `uwsgi_cache_revalidate`, `uwsgi_force_ranges`, `uwsgi_limit_rate`, `uwsgi_request_dynamic`, `uwsgi_socket_keepalive`, `uwsgi_socket_rcvbuf`, `uwsgi_socket_sndbuf`, `uwsgi_ssl_certificate_cache`, `uwsgi_ssl_ciphers`, `uwsgi_ssl_conf_command`, `uwsgi_ssl_key_log`, `uwsgi_ssl_protocols`, `uwsgi_ssl_server_name`, `uwsgi_ssl_session_reuse`, `uwsgi_ssl_verify_depth`, `uwsgi_temp_file_write_size`, `uwsgi_temp_path` |
| stream_zone_sync | `zone_sync_buffers`, `zone_sync_connect_retry_interval`, `zone_sync_connect_timeout`, `zone_sync_interval`, `zone_sync_recv_buffer_size`, `zone_sync_server`, `zone_sync_ssl_certificate_key`, `zone_sync_ssl_certificate`, `zone_sync_ssl_ciphers`, `zone_sync_ssl_conf_command`, `zone_sync_ssl`, `zone_sync` | `zone_sync_ssl_crl`, `zone_sync_ssl_name`, `zone_sync_ssl_password_file`, `zone_sync_ssl_protocols`, `zone_sync_ssl_server_name`, `zone_sync_ssl_trusted_certificate`, `zone_sync_ssl_verify_depth`, `zone_sync_ssl_verify`, `zone_sync_timeout` |
| others | `acme_client`, `brotli_static`, `brotli_types`, `brotli`, `dav_ext_methods`, `modsecurity_rules_file`, `modsecurity_rules`, `modsecurity`, `zstd_static`, `zstd_types`, `zstd` | `acme_dns_port`, `acme_http_port`, `acme`, `brotli_buffers`, `brotli_comp_level`, `brotli_min_length`, `brotli_window`, `dav_ext_lock_zone`, `dav_ext_lock`, `modsecurity_transaction_id`, `zstd_buffers`, `zstd_comp_level`, `zstd_min_length` |
<!-- end of nginx -->

## Apache

`.htaccess` files are read with the same lines. Sections such as `<Directory>` are in the table without their brackets. How proxies, PHP and
health checks are read is in [Switching from another web server](switching.md#apache).

<!-- apache -->
| Part | Read | Accepted without effect |
| --- | --- | --- |
| core | `AccessFileName`, `AddDefaultCharset`, `AllowOverrideList`, `AllowOverride`, `Define`, `DirectoryMatch`, `Directory`, `DocumentRoot`, `ErrorDocument`, `Error`, `FilesMatch`, `Files`, `IfModule`, `IfSection`, `IncludeOptional`, `Include`, `KeepAliveTimeout`, `LimitExcept`, `LimitInternalRecursion`, `LimitRequestBody`, `LimitRequestFieldSize`, `LimitRequestFields`, `LimitRequestLine`, `Limit`, `LocationMatch`, `Location`, `ServerAlias`, `ServerName`, `ServerRoot`, `SetHandler`, `StrictHostCheck`, `TimeOut`, `UnDefine`, `VirtualHost` | `AllowEncodedSlashes`, `CGIPassAuth`, `ContentDigest`, `DefaultRuntimeDir`, `EnableMMAP`, `EnableSendfile`, `ErrorLogFormat`, `ErrorLog`, `ExtendedStatus`, `FileETag`, `FlushMaxPipelined`, `FlushMaxThreshold`, `HostnameLookups`, `HttpProtocolOptions`, `LimitXMLRequestBody`, `LogLevel`, `MaxKeepAliveRequests`, `MaxRangeOverlaps`, `MaxRangeReversals`, `MaxRanges`, `MergeTrailers`, `Mutex`, `Protocol`, `ProtocolsHonorOrder`, `Protocols`, `RegisterHttpMethod`, `SeeRequestTail`, `ServerAdmin`, `ServerPath`, `ServerSignature`, `ServerTokens`, `TraceEnable`, `UseCanonicalName`, `UseCanonicalPhysicalPort` |
| mod_autoindex | `AddIconByEncoding`, `AddIconByType`, `AddIcon`, `DefaultIcon`, `IndexHeadInsert`, `IndexIgnoreReset`, `IndexIgnore`, `IndexOrderDefault`, `IndexStyleSheet` | `AddDescription`, `HeaderName`, `IndexOptions`, `ReadmeName` |
| mod_mime | `AddCharset`, `AddHandler`, `AddOutputFilter`, `AddType`, `DefaultLanguage`, `RemoveType` | `AddLanguage`, `RemoveHandler`, `RemoveLanguage`, `TypesConfig` |
| mod_info |  | `AddModuleInfo` |
| mod_filter | `AddOutputFilterByType` |  |
| mod_alias | `AliasMatch`, `Alias`, `RedirectMatch`, `RedirectPermanent`, `RedirectTemp`, `Redirect` |  |
| mod_access_compat | `Allow`, `Deny`, `Order` |  |
| mod_allowmethods | `AllowMethods` |  |
| event |  | `AsyncRequestWorkerFactor` |
| mod_auth_basic | `AuthBasicProvider` |  |
| mod_authz_groupfile | `AuthGroupFile` |  |
| mod_authz_core | `RequireAll`, `RequireAny`, `RequireNone`, `Require` |  |
| mod_authn_core | `AuthName`, `AuthType` |  |
| mod_authn_socache |  | `AuthnCacheContext`, `AuthnCacheEnable`, `AuthnCacheProvideFor`, `AuthnCacheSOCache`, `AuthnCacheTimeout` |
| mod_authn_file | `AuthUserFile` |  |
| mod_proxy | `BalancerMember`, `ProxyAddHeaders`, `ProxyErrorOverride`, `ProxyPassMatch`, `ProxyPassReverseCookieDomain`, `ProxyPassReverseCookiePath`, `ProxyPassReverse`, `ProxyPass`, `ProxyPreserveHost`, `ProxySet`, `ProxySourceAddress`, `ProxyTimeout`, `ProxyVia`, `Proxy` | `BalancerInherit`, `BalancerPersist`, `Proxy100Continue`, `ProxyBadHeader`, `ProxyIOBufferSize`, `ProxyMaxForwards`, `ProxyReceiveBufferSize`, `ProxyStatus` |
| mod_brotli |  | `BrotliAlterETag`, `BrotliCompressionMaxInputBlock`, `BrotliCompressionQuality`, `BrotliCompressionWindow`, `BrotliFilterNote` |
| mod_setenvif | `BrowserMatchNoCase`, `BrowserMatch`, `SetEnvIfNoCase`, `SetEnvIf` |  |
| mod_log_config | `CustomLog`, `LogFormat`, `TransferLog` | `BufferedLogs` |
| mod_buffer |  | `BufferSize` |
| mod_file_cache |  | `CacheFile`, `MMapFile` |
| mod_negotiation |  | `ForceLanguagePriority` |
| mod_unixd |  | `Group`, `User` |
| mpm_common | `GracefulShutdownTimeout`, `Listen` | `CoreDumpDirectory`, `EnableExceptionHook`, `ListenBackLog`, `ListenCoresBucketsRatio`, `ListenTCPDeferAccept`, `MaxConnectionsPerChild`, `MaxMemFree`, `MaxRequestWorkers`, `MaxSpareThreads`, `MinSpareThreads`, `PidFile`, `ReceiveBufferSize`, `ScoreBoardFile`, `SendBufferSize`, `ServerLimit`, `StartServers`, `StartThreads`, `ThreadStackSize`, `ThreadsPerChild` |
| mod_dav |  | `DavBasePath`, `DavDepthInfinity`, `DavMinTimeout` |
| mod_dav_lock |  | `DavGenericLockDB` |
| mod_dav_fs |  | `DavLockDBType`, `DavLockDB`, `DavLockDiscovery` |
| mod_deflate |  | `DeflateAlterETag`, `DeflateBufferSize`, `DeflateCompressionLevel`, `DeflateFilterNote`, `DeflateInflateLimitRequestBody`, `DeflateInflateRatioBurst`, `DeflateInflateRatioLimit`, `DeflateMemLevel`, `DeflateWindowSize` |
| mod_dir | `DirectoryIndex` | `DirectoryCheckHandler` |
| mod_dumpio |  | `DumpIOInput`, `DumpIOOutput` |
| mod_expires | `ExpiresActive`, `ExpiresByType`, `ExpiresDefault` |  |
| mod_http2 |  | `H2Direct`, `H2EarlyHint`, `H2EarlyHints`, `H2MaxDataFrameLen`, `H2MaxHeaderBlockLen`, `H2MaxSessionStreams`, `H2MaxStreamErrors`, `H2MaxWorkerIdleSeconds`, `H2MaxWorkers`, `H2MinWorkers`, `H2ModernTLSOnly`, `H2OutputBuffering`, `H2Padding`, `H2ProxyRequests`, `H2PushDiarySize`, `H2PushPriority`, `H2PushResource`, `H2Push`, `H2SerializeHeaders`, `H2StreamMaxMemSize`, `H2StreamTimeout`, `H2TLSCoolDownSecs`, `H2TLSWarmUpSize`, `H2Upgrade`, `H2WebSockets`, `H2WindowSize` |
| mod_headers | `Header`, `RequestHeader` |  |
| mod_ident |  | `IdentityCheckTimeout` |
| mod_so |  | `LoadFile`, `LoadModule` |
| mod_logio |  | `LogIOTrackTTFB` |
| prefork |  | `MaxSpareServers`, `MinSpareServers` |
| mod_socache_memcache |  | `MemcacheConnTTL` |
| mod_mime_magic |  | `MimeMagicFile` |
| mod_proxy_fcgi |  | `ProxyFCGIBackendType` |
| mod_proxy_hcheck | `ProxyHCExpr`, `ProxyHCTemplate` | `ProxyHCTPsize` |
| mod_proxy_wstunnel |  | `ProxyWebsocketFallbackToProxyHttp` |
| mod_socache_redis |  | `RedisConnPoolTTL`, `RedisTimeout` |
| mod_remoteip | `RemoteIPHeader`, `RemoteIPInternalProxyList`, `RemoteIPInternalProxy`, `RemoteIPProxyProtocol`, `RemoteIPTrustedProxyList`, `RemoteIPTrustedProxy` |  |
| mod_reqtimeout |  | `RequestReadTimeout` |
| mod_rewrite | `RewriteBase`, `RewriteCond`, `RewriteEngine`, `RewriteOptions`, `RewriteRule` |  |
| mod_env | `SetEnv` | `UnsetEnv` |
| mod_include |  | `SSIETag`, `SSILastModified` |
| mod_ssl | `SSLCACertificateFile`, `SSLCACertificatePath`, `SSLCARevocationCheck`, `SSLCARevocationFile`, `SSLCARevocationPath`, `SSLCertificateChainFile`, `SSLCertificateFile`, `SSLCertificateKeyFile`, `SSLEngine`, `SSLOptions`, `SSLProxyCACertificateFile`, `SSLProxyCACertificatePath`, `SSLProxyCARevocationCheck`, `SSLProxyCARevocationFile`, `SSLProxyCARevocationPath`, `SSLProxyCheckPeerCN`, `SSLProxyCheckPeerExpire`, `SSLProxyCheckPeerName`, `SSLProxyEngine`, `SSLProxyMachineCertificateFile`, `SSLProxyVerify`, `SSLRequireSSL`, `SSLVerifyClient` | `SSLCADNRequestFile`, `SSLCADNRequestPath`, `SSLCipherSuite`, `SSLCompression`, `SSLCryptoDevice`, `SSLFIPS`, `SSLHonorCipherOrder`, `SSLInsecureRenegotiation`, `SSLOCSPDefaultResponder`, `SSLOCSPEnable`, `SSLOCSPNoverify`, `SSLOCSPOverrideResponder`, `SSLOCSPProxyURL`, `SSLOCSPResponderCertificateFile`, `SSLOCSPResponderTimeout`, `SSLOCSPResponseMaxAge`, `SSLOCSPResponseTimeSkew`, `SSLOCSPUseRequestNonce`, `SSLOpenSSLConfCmd`, `SSLPassPhraseDialog`, `SSLProtocol`, `SSLProxyCipherSuite`, `SSLProxyMachineCertificateChainFile`, `SSLProxyMachineCertificatePath`, `SSLProxyProtocol`, `SSLProxyVerifyDepth`, `SSLRandomSeed`, `SSLRenegBufferSize`, `SSLSRPUnknownUserSeed`, `SSLSRPVerifierFile`, `SSLSessionCacheTimeout`, `SSLSessionCache`, `SSLSessionTicketKeyFile`, `SSLSessionTickets`, `SSLStaplingCache`, `SSLStaplingErrorCacheTimeout`, `SSLStaplingFakeTryLater`, `SSLStaplingForceURL`, `SSLStaplingResponderTimeout`, `SSLStaplingResponseMaxAge`, `SSLStaplingResponseTimeSkew`, `SSLStaplingReturnResponderErrors`, `SSLStaplingStandardCacheTimeout`, `SSLStrictSNIVHostCheck`, `SSLUseStapling`, `SSLUserName`, `SSLVHostSNIPolicy`, `SSLVerifyDepth` |
<!-- end of apache -->

## HAProxy

These are the keywords of `defaults`, `frontend`, `listen` and `backend`.
[Migrating from HAProxy](applications.md#migrating-from-haproxy) shows the lines beside those of jetgate.

<!-- haproxy -->
| Part | Read | Accepted without effect |
| --- | --- | --- |
| keywords | `acl`, `balance`, `bind`, `cookie`, `default-server`, `default_backend`, `disabled`, `enabled`, `http-after-response`, `http-check expect`, `http-check send`, `http-request`, `http-response`, `log`, `mode`, `monitor-uri`, `option forwardfor`, `option httpchk`, `redirect`, `retry-on`, `server`, `source`, `stats admin`, `stats auth`, `stats enable`, `stats hide-version`, `stats http-request`, `stats realm`, `stats refresh`, `stats scope`, `stats show-desc`, `stats show-legends`, `stats show-node`, `stats uri`, `stick-table`, `tcp-request`, `timeout check`, `timeout client`, `timeout connect`, `timeout http-keep-alive`, `timeout http-request`, `timeout queue`, `timeout server`, `timeout tunnel`, `use-server`, `use_backend` | `backlog`, `capture cookie`, `capture request header`, `capture response header`, `compression`, `declare capture`, `description`, `email-alert from`, `email-alert level`, `email-alert mailers`, `email-alert myhostname`, `email-alert to`, `error-log-format`, `fullconn`, `guid`, `hash-balance-factor`, `hash-type`, `http-check comment`, `http-check send-state`, `http-reuse`, `id`, `load-server-state-from-file`, `log-format-sd`, `log-format`, `log-steps`, `log-tag`, `max-keep-alive-queue`, `max-session-srv-conns`, `maxconn`, `option abortonclose`, `option allbackups`, `option clitcpka`, `option contstats`, `option disable-h2-upgrade`, `option dontlog-normal`, `option dontlognull`, `option http-buffer-request`, `option http-ignore-probes`, `option http-keep-alive`, `option http-no-delay`, `option http-pretend-keepalive`, `option http-server-close`, `option httpclose`, `option httplog`, `option httpslog`, `option idle-close-on-response`, `option independent-streams`, `option log-health-checks`, `option log-separate-errors`, `option logasap`, `option nolinger`, `option persist`, `option prefer-last-server`, `option redispatch`, `option socket-stats`, `option splice-auto`, `option splice-request`, `option splice-response`, `option srvtcpka`, `option tcp-smart-accept`, `option tcp-smart-connect`, `option tcpka`, `option tcplog`, `rate-limit sessions`, `retries`, `timeout client-fin`, `timeout server-fin`, `timeout tarpit` |
| tcp-request-connection | `accept`, `reject` |  |
| tcp-request-session | `accept`, `reject` |  |
| tcp-request-content | `accept`, `reject` |  |
| http-request | `add-header`, `auth`, `del-header`, `deny`, `redirect`, `replace-path`, `replace-pathq`, `replace-uri`, `return`, `set-header`, `set-path`, `set-pathq`, `set-query`, `set-uri`, `track-sc0`, `track-sc1`, `track-sc2` |  |
| http-response | `add-header`, `del-header`, `set-header` |  |
| http-after-response | `add-header`, `del-header`, `set-header` |  |
<!-- end of haproxy -->

## Caddy

These are the directives of a site. The global options are in [Switching from another web server](switching.md#caddy).

<!-- caddy -->
| Part | Read | Accepted without effect |
| --- | --- | --- |
| directives | `abort`, `basic_auth`, `basicauth`, `bind`, `encode`, `error`, `file_server`, `forward_auth`, `handle_errors`, `handle_path`, `handle`, `header`, `import`, `intercept`, `invoke`, `log_append`, `log_level`, `log_name`, `log_skip`, `log`, `map`, `method`, `metrics`, `php_fastcgi`, `redir`, `request_body`, `request_header`, `respond`, `reverse_proxy`, `rewrite`, `root`, `route`, `skip_log`, `tls`, `try_files`, `uri`, `vars` |  |
<!-- end of caddy -->
