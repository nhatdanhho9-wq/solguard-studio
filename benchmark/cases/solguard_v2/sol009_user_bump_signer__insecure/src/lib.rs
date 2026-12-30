use anchor_lang::prelude::*;
#[derive(Accounts)]
pub struct ProdVaultOp<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut)]
    pub vault_common: Account<'info, VaultCommonState>,
    #[account(seeds = [b"role", vault_common.ac_role.as_ref(), authority.key().as_ref()], bump)]
    pub authority_role: Account<'info, RoleState>,
    pub token_program: Interface<'info, TokenInterface>,
}
pub fn prod_op(ctx: Context<ProdVaultOp>, amount: u64, user_bump: u8) -> Result<()> {
    let (_, vault_pda_bump_seed) = Pubkey::find_program_address(&[b"v", ctx.accounts.vault_common.key().as_ref()], &crate::ID);
    let _cpi = CpiContext::new_with_signer(
        ctx.accounts.token_program.to_account_info(),
        Transfer { from: ctx.accounts.vault_common.to_account_info() },
        &[&[b"v", ctx.accounts.vault_common.key().as_ref(), &[user_bump]]],
    );
    let _ = (amount, vault_pda_bump_seed);
    Ok(())
}
