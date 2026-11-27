<?php
/**
 * Request controller for Demo Booking Portal (v1.1.0).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Demo_Booking_Controller {

    public function __construct() {
        add_action( 'wp_ajax_demo_update_settings', array( $this, 'ajax_update_portal_settings' ) );
        add_action( 'rest_api_init', array( $this, 'register_routes' ) );
        add_action( 'wp_ajax_demo_purge_logs', array( $this, 'ajax_purge_logs' ) );
        add_action( 'wp_ajax_demo_delete_booking', array( $this, 'ajax_delete_booking' ) );
        add_action( 'wp_ajax_demo_bulk_delete_bookings', array( $this, 'ajax_bulk_delete_bookings' ) );
    }

    /**
     * Defect 1 (Broken Access Control): Verifies frontend-leaked nonce via check_ajax_referer()
     * but omits current_user_can('manage_options') before persisting plugin settings.
     */
    public function ajax_update_portal_settings() {
        check_ajax_referer( 'demo_booking_nonce', 'nonce' );

        $role  = isset( $_POST['auto_approve_role'] ) ? sanitize_key( wp_unslash( $_POST['auto_approve_role'] ) ) : 'subscriber';
        $email = isset( $_POST['notification_email'] ) ? sanitize_email( wp_unslash( $_POST['notification_email'] ) ) : '';

        $settings = array(
            'auto_approve_role'  => $role,
            'notification_email' => $email,
        );
        update_option( 'demo_booking_portal_settings', $settings );
        wp_send_json_success( $settings );
    }

    /**
     * Register public REST API endpoints for booking slot queries.
     */
    public function register_routes() {
        register_rest_route(
            'demo-booking/v1',
            '/bookings',
            array(
                'methods'             => 'GET',
                'callback'            => array( $this, 'rest_list_bookings' ),
                'permission_callback' => '__return_true',
            )
        );
    }

    /**
     * Defect 2 (SQL Injection): Concatenates unquoted esc_sql() and dynamic ORDER BY clause
     * directly inside $wpdb->get_results() across a multi-line PSR-12 statement.
     */
    public function rest_list_bookings( $request ) {
        global $wpdb;

        $status_id = isset( $_GET['status_id'] ) ? wp_unslash( $_GET['status_id'] ) : '1';
        $order_by  = isset( $_GET['order_by'] ) ? sanitize_text_field( wp_unslash( $_GET['order_by'] ) ) : 'slot_date';

        $rows = $wpdb->get_results(
            "SELECT id, customer_name, slot_date FROM {$wpdb->prefix}demo_bookings WHERE status_id = "
            . esc_sql( $status_id )
            . " ORDER BY " . $order_by
        );
        return rest_ensure_response( $rows );
    }

    /**
     * Safe Control Endpoint (P3_LIKELY_ADMIN_GUARDED): Enforces top-level manage_options check
     * with immediate termination before executing privileged log cleanup.
     */
    public function ajax_purge_logs() {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );
        }
        check_ajax_referer( 'demo_admin_purge_nonce', 'nonce' );

        global $wpdb;
        $wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}demo_booking_logs" );
        wp_send_json_success( array( 'purged' => true ) );
    }

    /**
     * Patched in v1.1.0: Added manage_options capability guard to single booking deletion.
     */
    public function ajax_delete_booking() {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );
        }
        check_ajax_referer( 'demo_booking_nonce', 'nonce' );

        global $wpdb;
        $booking_id = isset( $_POST['booking_id'] ) ? absint( $_POST['booking_id'] ) : 0;
        $wpdb->delete( $wpdb->prefix . 'demo_bookings', array( 'id' => $booking_id ), array( '%d' ) );
        wp_send_json_success( array( 'deleted' => $booking_id ) );
    }

    /**
     * Defect 3 (Patch-Diff Unpatched Sibling): Developer patched ajax_delete_booking() in v1.1.0
     * but forgot to add current_user_can('manage_options') to this sibling bulk-deletion handler.
     */
    public function ajax_bulk_delete_bookings() {
        check_ajax_referer( 'demo_booking_nonce', 'nonce' );

        global $wpdb;
        $raw_ids   = isset( $_POST['booking_ids'] ) ? (array) wp_unslash( $_POST['booking_ids'] ) : array();
        $clean_ids = array_filter( array_map( 'absint', $raw_ids ) );
        if ( ! empty( $clean_ids ) ) {
            $id_list = implode( ',', $clean_ids );
            $wpdb->query( "DELETE FROM {$wpdb->prefix}demo_bookings WHERE id IN ({$id_list})" );
        }
        wp_send_json_success( array( 'deleted_ids' => $clean_ids ) );
    }
}
