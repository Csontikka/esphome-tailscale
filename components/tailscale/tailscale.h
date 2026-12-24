#pragma once

#include <atomic>
#include "esphome/core/component.h"
#include "esphome/core/log.h"

#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_TEXT_SENSOR
#include "esphome/components/text_sensor/text_sensor.h"
#endif
#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif

#ifdef USE_BUTTON
#include "esphome/components/button/button.h"
#endif
#ifdef USE_SWITCH
#include "esphome/components/switch/switch.h"
#endif
#ifdef USE_TEXT
#include "esphome/components/text/text.h"
#endif

#include "microlink.h"

namespace esphome {
namespace tailscale {

class TailscaleComponent : public Component {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  void on_shutdown() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  // Setters called from codegen
  void set_auth_key(const std::string &key) { this->auth_key_ = key; }
  void set_hostname(const std::string &hostname) { this->hostname_ = hostname; }
  void set_ipn_version(const std::string &v) { this->ipn_version_ = v; }
  void set_max_peers(uint8_t max) { this->max_peers_ = max; }
  void set_login_server(const std::string &server) { this->login_server_ = server; }
  void set_telemetry_disabled(bool disabled) { this->telemetry_disabled_ = disabled; }
  void set_netcheck_override(bool enabled) { this->netcheck_override_ = enabled; }
  void set_netcheck_override_threshold(uint32_t ms) { this->netcheck_override_threshold_ms_ = ms; }
  void set_derp_tls_verify(bool enabled) { this->derp_tls_verify_ = enabled; }
  void set_derp_region(uint16_t region) { this->derp_region_ = region; }
  void set_wireguard_port(uint16_t port) { this->wireguard_port_ = port; }
#ifdef USE_SWITCH
  void set_debug_log_switch(switch_::Switch *sw) { this->debug_log_switch_ = sw; }
#endif
  void apply_debug_log(bool enabled);
  void apply_runtime_auth_key(const std::string &key);
  bool is_auth_key_overridden() const { return this->auth_key_overridden_; }
#ifdef USE_TEXT
  void set_auth_key_text(text::Text *t) { this->auth_key_text_ = t; }
#endif

#ifdef USE_BINARY_SENSOR
  void set_connected_binary_sensor(binary_sensor::BinarySensor *sensor) {
    this->connected_sensor_ = sensor;
  }
  void set_key_expiry_warning_binary_sensor(binary_sensor::BinarySensor *sensor) {
    this->key_expiry_warning_sensor_ = sensor;
  }
  void set_ha_connected_binary_sensor(binary_sensor::BinarySensor *sensor) {
    this->ha_connected_sensor_ = sensor;
  }
  void set_vpn_auto_rollback_binary_sensor(binary_sensor::BinarySensor *sensor) {
    this->vpn_auto_rollback_sensor_ = sensor;
  }
#endif
#ifdef USE_TEXT_SENSOR
  void set_ip_address_text_sensor(text_sensor::TextSensor *sensor) {
    this->ip_address_sensor_ = sensor;
  }
  void set_hostname_text_sensor(text_sensor::TextSensor *sensor) {
    this->hostname_sensor_ = sensor;
  }
  void set_memory_mode_text_sensor(text_sensor::TextSensor *sensor) {
    this->memory_mode_sensor_ = sensor;
  }
  void set_peer_status_text_sensor(text_sensor::TextSensor *sensor) {
    this->peer_status_sensor_ = sensor;
  }
  void set_setup_status_text_sensor(text_sensor::TextSensor *sensor) {
    this->setup_status_sensor_ = sensor;
  }
  void set_magicdns_text_sensor(text_sensor::TextSensor *sensor) {
    this->magicdns_sensor_ = sensor;
  }
  void set_peer_list_text_sensor(text_sensor::TextSensor *sensor) {
    this->peer_list_sensor_ = sensor;
  }
  void set_tailnet_name_text_sensor(text_sensor::TextSensor *sensor) {
    this->tailnet_name_sensor_ = sensor;
  }
  void set_key_expiry_text_sensor(text_sensor::TextSensor *sensor) {
    this->key_expiry_sensor_ = sensor;
  }
  void set_ha_connection_route_text_sensor(text_sensor::TextSensor *sensor) {
    this->ha_route_sensor_ = sensor;
  }
  void set_ha_connection_ip_text_sensor(text_sensor::TextSensor *sensor) {
    this->ha_ip_sensor_ = sensor;
  }
  void set_control_plane_text_sensor(text_sensor::TextSensor *sensor) {
    this->control_plane_sensor_ = sensor;
  }
  void set_login_server_text_sensor(text_sensor::TextSensor *sensor) {
    this->login_server_sensor_ = sensor;
  }
  void set_auth_key_status_text_sensor(text_sensor::TextSensor *sensor) {
    this->auth_key_status_sensor_ = sensor;
  }
#endif
#ifdef USE_SWITCH
  void set_enable_switch(switch_::Switch *sw) { this->enable_switch_ = sw; }
#endif
#ifdef USE_SENSOR
  void set_peers_total_sensor(sensor::Sensor *sensor) { this->peers_total_sensor_ = sensor; }
  void set_peers_online_sensor(sensor::Sensor *sensor) { this->peers_online_sensor_ = sensor; }
  void set_peers_direct_sensor(sensor::Sensor *sensor) { this->peers_direct_sensor_ = sensor; }
  void set_peers_derp_sensor(sensor::Sensor *sensor) { this->peers_derp_sensor_ = sensor; }
  void set_peers_max_sensor(sensor::Sensor *sensor) { this->peers_max_sensor_ = sensor; }
  void set_uptime_sensor(sensor::Sensor *sensor) { this->uptime_sensor_ = sensor; }
  void set_connections_sensor(sensor::Sensor *sensor) { this->connections_sensor_ = sensor; }
#endif

  bool is_connected() const;
  std::string get_vpn_ip() const;
  int get_peer_count() const;
  void request_reconnect();
  void set_tailscale_enabled(bool enabled);
  void confirm_enable_rollback();

 protected:
  // Static callbacks for microlink
  static void state_callback(microlink_t *ml, microlink_state_t state, void *user_data);
  static void peer_callback(microlink_t *ml, const microlink_peer_info_t *peer, void *user_data);

  void publish_state_();
  void start_microlink_();
  uint16_t local_port_() const;
  /// Detach the running instance (callbacks off, cached state back to idle)
  /// and stop + destroy it in a background task.
  void detach_and_stop_instance_();
  /// Create the background stop task for pending_stop_ml_; false if it could not be created.
  bool spawn_stop_task_();
  /// A start attempt failed: schedule the next one instead of giving up.
  void start_failed_(const char *what);
  void check_ip_config_(const char *vpn_ip);
  void send_ip_notification_();
  std::string detect_ha_route_(std::string *out_ip = nullptr);
  void save_runtime_auth_key_(const std::string &key);
  void try_save_auth_key_();
  void publish_auth_key_status_();

  // Config
  std::string auth_key_;
  std::string hostname_;
  std::string ipn_version_;  // Hostinfo.IPNVersion; empty = report nothing (default)
  uint8_t max_peers_{16};
  std::string login_server_;
  bool telemetry_disabled_{false};
  bool netcheck_override_{false};
  uint32_t netcheck_override_threshold_ms_{10};
  bool derp_tls_verify_{true};
  uint16_t derp_region_{0};  // home DERP region set in YAML; 0 = built-in default
  uint16_t wireguard_port_{0};  // local UDP port set in YAML; 0 = derived from the MAC address

  // Runtime
  microlink_t *ml_{nullptr};
  std::atomic<microlink_state_t> current_state_{ML_STATE_IDLE};
  std::atomic<bool> state_changed_{false};
  bool psram_available_{false};

 public:
  /// PSRAM size in bytes, 0 when absent. Chips without PSRAM support (C3, C6)
  /// do not even link esp_psram_get_size(), hence the wrapper (#48).
  static size_t psram_size();

 protected:
  bool ip_notify_pending_{false};
  uint32_t last_hint_ms_{0};
  std::string vpn_ip_str_;
  std::string tailnet_name_;
  uint32_t connected_since_ms_{0};
  uint32_t connection_count_{0};
  uint32_t last_sensor_publish_ms_{0};
  uint32_t microlink_start_ms_{0};
  // An instance that still has to be stopped but whose stop task could not be
  // created yet (out of memory); retried from loop().
  microlink_t *pending_stop_ml_{nullptr};
  // Start retry after a failed start: consecutive failures, when the last one
  // happened, and how long to wait before the next attempt (0 = no wait).
  uint8_t start_failures_{0};
  uint32_t start_failed_ms_{0};
  uint32_t start_retry_wait_ms_{0};
  bool registration_failed_logged_{false};
  bool initial_publish_done_{false};
  std::atomic<bool> vpn_stopping_{false};

  // Reconnect state machine
  enum ReconnectPhase : uint8_t { RECONNECT_IDLE, RECONNECT_REBIND, RECONNECT_FULL, RECONNECT_REBOOT };
  ReconnectPhase reconnect_phase_{RECONNECT_IDLE};
  uint32_t reconnect_start_ms_{0};
  // connection_count_ when the rebind was requested: the rebind has succeeded
  // once the control connection came up again, i.e. the count moved on.
  uint32_t reconnect_base_count_{0};

  // Switch rollback state (60s dead man's switch)
  bool enable_rollback_pending_{false};
  bool enable_rollback_value_{true};
  uint32_t enable_rollback_ms_{0};
  bool tailscale_user_enabled_{true};

  // Runtime auth key (NVS override)
  std::string runtime_auth_key_;
  int64_t runtime_auth_key_ts_{0};
  bool auth_key_overridden_{false};
  std::string pending_auth_key_;
  uint8_t auth_key_sync_retries_{0};

#ifdef USE_BINARY_SENSOR
  binary_sensor::BinarySensor *connected_sensor_{nullptr};
  binary_sensor::BinarySensor *key_expiry_warning_sensor_{nullptr};
  binary_sensor::BinarySensor *ha_connected_sensor_{nullptr};
  binary_sensor::BinarySensor *vpn_auto_rollback_sensor_{nullptr};
#endif
#ifdef USE_TEXT_SENSOR
  text_sensor::TextSensor *ip_address_sensor_{nullptr};
  text_sensor::TextSensor *hostname_sensor_{nullptr};
  text_sensor::TextSensor *memory_mode_sensor_{nullptr};
  text_sensor::TextSensor *peer_status_sensor_{nullptr};
  text_sensor::TextSensor *setup_status_sensor_{nullptr};
  text_sensor::TextSensor *magicdns_sensor_{nullptr};
  text_sensor::TextSensor *peer_list_sensor_{nullptr};
  text_sensor::TextSensor *tailnet_name_sensor_{nullptr};
  text_sensor::TextSensor *key_expiry_sensor_{nullptr};
  text_sensor::TextSensor *ha_route_sensor_{nullptr};
  text_sensor::TextSensor *ha_ip_sensor_{nullptr};
  text_sensor::TextSensor *control_plane_sensor_{nullptr};
  text_sensor::TextSensor *login_server_sensor_{nullptr};
  text_sensor::TextSensor *auth_key_status_sensor_{nullptr};
#endif
#ifdef USE_SENSOR
  sensor::Sensor *peers_total_sensor_{nullptr};
  sensor::Sensor *peers_online_sensor_{nullptr};
  sensor::Sensor *peers_direct_sensor_{nullptr};
  sensor::Sensor *peers_derp_sensor_{nullptr};
  sensor::Sensor *peers_max_sensor_{nullptr};
  sensor::Sensor *uptime_sensor_{nullptr};
  sensor::Sensor *connections_sensor_{nullptr};
#endif
#ifdef USE_SWITCH
  switch_::Switch *enable_switch_{nullptr};
  switch_::Switch *debug_log_switch_{nullptr};
#endif
#ifdef USE_TEXT
  text::Text *auth_key_text_{nullptr};
#endif
};

#ifdef USE_BUTTON
class TailscaleReconnectButton : public button::Button, public Component {
 public:
  void set_parent(TailscaleComponent *parent) { this->parent_ = parent; }

 protected:
  void press_action() override { this->parent_->request_reconnect(); }
  TailscaleComponent *parent_{nullptr};
};
#endif

#ifdef USE_SWITCH
class TailscaleEnableSwitch : public switch_::Switch, public Component {
 public:
  void set_parent(TailscaleComponent *parent) { this->parent_ = parent; }
  void setup() override { this->publish_state(true); }

 protected:
  void write_state(bool state) override {
    this->parent_->set_tailscale_enabled(state);
    this->publish_state(state);
  }
  TailscaleComponent *parent_{nullptr};
};

class TailscaleDebugLogSwitch : public switch_::Switch, public Component {
 public:
  void set_parent(TailscaleComponent *parent) { this->parent_ = parent; }
  void setup() override {
    bool restored;
    if (this->get_initial_state_with_restore_mode().has_value()) {
      restored = *this->get_initial_state_with_restore_mode();
    } else {
      restored = false;
    }
    this->write_state(restored);
  }

 protected:
  void write_state(bool state) override {
    this->parent_->apply_debug_log(state);
    this->publish_state(state);
  }
  TailscaleComponent *parent_{nullptr};
};
#endif

#ifdef USE_TEXT
class TailscaleAuthKeyText : public text::Text, public Component {
 public:
  void set_parent(TailscaleComponent *parent) { this->parent_ = parent; }
  void setup() override { this->publish_state(""); }

 protected:
  void control(const std::string &value) override {
    if (value == "********") return;
    this->parent_->apply_runtime_auth_key(value);
    this->publish_state(value.empty() ? "" : "********");
  }
  TailscaleComponent *parent_{nullptr};
};
#endif

}  // namespace tailscale
}  // namespace esphome
