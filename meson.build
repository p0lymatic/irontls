project('irontls', 'cpp',
  version: run_command('cat', 'VERSION', check: true).stdout().strip(),
  license: 'MIT',
  default_options: ['cpp_std=c++17', 'warning_level=2'])

cpp = meson.get_compiler('cpp')
python3 = find_program('python3')
curl_dep = dependency('libcurl')
openssl_dep = dependency('openssl')
threads_dep = dependency('threads')
librt_dep = cpp.find_library('rt', required: false)

inc = include_directories('include')

ca_bundle_header = custom_target(
  'irontls-ca-bundle-data',
  input: 'certs/cacert.pem',
  output: 'irontls_ca_bundle_data.hpp',
  command: [python3, files('scripts/embed_ca_bundle.py'), '@INPUT@', '@OUTPUT@'],
)

irontls_args = [
  '-DIRONTLS_DATA_DIR="' + get_option('prefix') / get_option('datadir') / 'irontls' + '"',
  '-DIRONTLS_SOURCE_DATA_DIR="' + meson.current_source_dir() / 'certs' + '"',
]

irontls_lib = static_library(
  'irontls',
  ['src/clock.cpp', 'src/tls.cpp', ca_bundle_header],
  include_directories: inc,
  dependencies: [curl_dep, openssl_dep, threads_dep, librt_dep],
  cpp_args: irontls_args,
  install: not meson.is_subproject(),
)

irontls_dep = declare_dependency(
  include_directories: inc,
  link_with: irontls_lib,
  dependencies: [curl_dep, openssl_dep, threads_dep, librt_dep],
)
meson.override_dependency('irontls', irontls_dep)

if not meson.is_subproject()
  install_headers(
    'include/irontls/irontls.hpp',
    'include/irontls/clock.hpp',
    'include/irontls/tls.hpp',
    subdir: 'irontls',
  )
  if get_option('install_certs')
    install_data('certs/cacert.pem', install_dir: get_option('datadir') / 'irontls/certs')
  endif
  install_data('LICENSE', 'THIRD_PARTY.md', install_dir: get_option('datadir') / 'doc/irontls')

  pkg = import('pkgconfig')
  pkg.generate(
    irontls_lib,
    name: 'irontls',
    description: 'Resilient TLS + NTP/HTTP clock verification library for libcurl/OpenSSL',
    requires: ['libcurl', 'openssl'],
    subdirs: '.',
  )
endif

if get_option('tests') and not meson.is_subproject()
  clock_test = executable('irontls-clock-test', 'tests/clock_test.cpp', dependencies: irontls_dep)
  test('NetClock SNTP v4 and HTTP Date sync', clock_test, timeout: 20)

  tls_test = executable('irontls-tls-test', 'tests/tls_test.cpp', dependencies: irontls_dep)
  test('NetTls CA priority and NetClock OpenSSL time override', python3,
       args: [files('tests/tls_fixture.py'), tls_test], timeout: 30)
endif

if get_option('examples')
  executable('irontls-https-get', 'examples/https_get.cpp', dependencies: irontls_dep)
endif
