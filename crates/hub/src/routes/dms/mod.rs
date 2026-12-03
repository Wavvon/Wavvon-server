mod conversations;
mod keys;
mod members;
mod messages;
mod models;

// Re-export all public items so server.rs paths remain unchanged.
pub(crate) use conversations::drop_group_seats;
pub use conversations::{
    add_conversation_member, create_conversation, get_conversation, list_conversations,
    remove_conversation_member, AddMemberRequest,
};
pub use keys::{get_sender_keys, push_sender_keys};
pub use members::{deliver_member_change, receive_member_change};
pub(crate) use messages::master_of;
pub use messages::{deliver_federated_dm_public, list_dm_messages, receive_federated_dm, send_dm};
