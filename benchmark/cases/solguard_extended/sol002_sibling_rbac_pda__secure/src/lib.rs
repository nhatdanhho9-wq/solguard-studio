use anchor_lang::prelude::*;

declare_id!("SoLGuardBench002B1111111111111111111111111");

#[program]
pub mod rbac_pda_secure {
    use super::*;

    pub fn update_oracle_feed(ctx: Context<UpdateFeed>, price: u64) -> Result<()> {
        ctx.accounts.feed.price = price;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct UpdateFeed<'info> {
    pub authority: Signer<'info>,
    #[account(mut)]
    pub feed: Account<'info, PriceFeedState>,
    #[account(address = feed.ac_role)]
    pub ac_role: Account<'info, RoleConfig>,
    #[account(
        seeds = [b"role", ac_role.key().as_ref(), authority.key().as_ref()],
        bump,
    )]
    pub authority_role: Account<'info, RoleAssignment>,
}

#[account]
pub struct PriceFeedState {
    pub ac_role: Pubkey,
    pub price: u64,
}

#[account]
pub struct RoleConfig {
    pub role_id: u8,
}

#[account]
pub struct RoleAssignment {
    pub granted: bool,
}
